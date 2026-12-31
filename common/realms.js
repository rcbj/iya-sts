// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: realms.js
//
// ---------------------------------------------------------------------------
// TRUST REALMS: SEVERAL LOGICAL COPIES OF THIS SERVICE IN ONE PROCESS.
//
// A trust realm is a whole mock identity service — its own configuration, its
// own signing key, its own sessions, tokens, applications, statistics and audit
// log — reached on the SAME sockets as every other, and told apart by a segment
// at the front of the path:
//
//   http://localhost:8081/oauth2/token                the DEFAULT realm
//   http://localhost:8081/realm/acme/oauth2/token     the realm `acme`
//
// THE DEFAULT REALM HAS AN EMPTY PREFIX AND THAT IS THE WHOLE CONTRACT OF THIS
// FILE. A service with no realms configured but the default one behaves exactly
// as it did before this module existed: nothing is stripped, no URL is
// rewritten, no store is partitioned differently, and every path in every
// document this service publishes is the path it always was. Every test, every
// container and every client that predates realms keeps working, and the way to
// keep that true is to check it here rather than in forty modules — see
// `active()`, which is the one predicate that decides whether ANY of this is
// switched on.
//
// ---------------------------------------------------------------------------
// HOW FORTY MODULES BECAME REALM-AWARE WITHOUT BEING EDITED
//
// The obvious implementation is to thread a realm argument through every
// function that reads a setting, mints a token or touches a store. That is
// several hundred call sites in twenty-odd files, every one of them a chance to
// drop the argument silently — a token minted for the wrong realm looks exactly
// like a token minted for the right one.
//
// So the realm is AMBIENT instead, held in an `AsyncLocalStorage` that
// `app.js`'s front middleware enters for the whole life of a request. Three
// consequences, and they are the reason this file is short:
//
//   * `config.value(key)` consults the current realm's overrides first, so
//     every one of the 200-odd reads in this service is realm-aware where it
//     stands. See `overridesOf()` and the slot it fills in config.js.
//   * `helpers.baseUrlOf(req)` appends the realm's prefix, so every issuer
//     identifier, every metadata document, every redirect and every form
//     action this service builds names the realm it was built in. That one
//     function is how eighty call sites came along for nothing.
//   * a store declared with `map()`, `arr()` or `obj()` below is PARTITIONED BY
//     REALM behind an unchanged Map/Array/Object interface, so converting one
//     is a one-line edit at the declaration and no edit at all at its hundred
//     readers.
//
// AsyncLocalStorage is the right primitive and not merely a convenient one: a
// request here is a chain of awaits and callbacks (an LDAP search, an RSA
// signature, a gRPC call), and a module-level `currentRealm` variable would be
// correct only until two requests for two realms overlapped — which is to say,
// correct in every test and wrong in every use. The failure would be a token
// signed with another realm's key under load and nothing else.
//
// ---------------------------------------------------------------------------
// WHAT A REALM DOES **NOT** GET ITS OWN OF, and why saying so matters.
//
// The sockets that are not HTTP have no path to put a realm segment in:
// Kerberos' UDP/TCP 88, the directory's 389 and 636, and SPIFFE's gRPC
// sockets. Nor can the certificate the main port presents carry a realm: it
// is a property of the socket rather than of the realm a request names on it,
// and it is shared. Each family that can be realm-aware on those sockets is
// realm-aware by a DIFFERENT discriminator — the Kerberos realm name inside
// the request, the base DN a search names, and for SPIFFE the ADDRESS a
// realm's own sockets are bound on (the process's four stay the default
// realm's).
// `kerberos/CLAUDE.md`, `ldap/CLAUDE.md` and `spiffe/CLAUDE.md` carry those;
// the index of which family is realm-aware how is in `realmSupport()` at the
// foot of this file, so that a reader can ask this service rather than guess.
// ---------------------------------------------------------------------------

const { AsyncLocalStorage } = require('async_hooks');
const bunyan = require('bunyan');
const url = require('url');
// config.js is required in the ORDINARY direction and it is safe: that module
// requires only bunyan and two leaves (config_file.js, error_codes.js), so it
// cannot reach back here. The
// dependency the other way — config.js needing to know a realm's overrides — is
// an INVERTED HOOK filled at the foot of this file, which is rule 3e's shape
// and passes rule 3e's test: a require in that direction would close a cycle.
const config = require('./config');
// The registry of failure codes, a LEAF. NOT audit.js, which requires this
// file: a failure here is logged with `errorCodes.tag()`, and a refusal handed
// back to the console or the management API carries its code NON-ENUMERABLY
// (`errorCodes.mark()` on the result), so a reply serialised from it is
// byte-for-byte what it was.
const errorCodes = require('./error_codes');
// A leaf (async_hooks and bunyan). The first write of a key inside a
// request keeps the value it replaced, so a later refusal of that request
// can put the store back (#2454). Requiring it cannot close a cycle: it
// requires nothing of this service.
const writeScope = require('../persistence/write_scope');
// The names an EST label may be — the enrollment profiles — for the one path
// position a realm shares with them (`matchPath()`, #251). A LEAF of data that
// requires nothing: `cert_enrollment.ts`, where the profiles are decided,
// requires this file and twenty others, so it could not be required here.
const enrollmentProfiles = require('./enrollment_profiles');

const log = bunyan.createLogger({ name: 'sts-realms' });

// The FIRST condition a list of refusals was built for, kept on the list. A
// later push must not overwrite it: the first sentence is the one a caller
// shows first, and the code should name the same condition.
function firstCode(target, code) {
  log.debug("Entering firstCode().");
  if (code && !errorCodes.codeOf(target)) {
    errorCodes.mark(target, code);
  }
  log.debug("Leaving firstCode().");
  return target;
}
config.registerLogger(log);

// ---------------------------------------------------------------------------
// THE DEFAULT REALM IS NOT A ROW IN THE TABLE BELOW AND THAT IS DELIBERATE.
//
// It cannot be created, renamed, re-prefixed or removed, because everything
// this service published before realms existed is published under it — so an
// operator who could delete it could delete the service. It is a constant here
// and the registry below holds only what somebody defined.
// ---------------------------------------------------------------------------
/**
 * The id of the default realm, which has an empty path prefix.
 */
const DEFAULT_ID = 'default';
// How long an on-demand store remembers a key the store said is absent
// (#820 part 2; see map()). Every write that could make it present forgets
// it sooner; this is the backstop.
const CommonProperties = require('./properties');
const ABSENT_MS = CommonProperties.ABSENT_MS;
const UNREAD_MS = CommonProperties.UNREAD_MS;

/**
 * The default realm's record: built in, never stored, and never removed or
 * re-prefixed. Its `domain` is `global.domain`, read when asked.
 */
const DEFAULT_REALM = {
  id: DEFAULT_ID,
  name: 'Default',
  description: 'The realm every path with no realm segment belongs to. It ' +
               'cannot be removed or re-prefixed: every URL this service ' +
               'published before trust realms existed is a URL in this realm.',
  builtin: true,
  createdAt: null,
  overrides: {}
};

// THE DEFAULT REALM'S DOMAIN IS `global.domain`, READ WHEN ASKED. A getter
// rather than a copy, because this object is built before the appconfig file
// is certain to have been read by every reader, and because a restart-only
// setting read twice gives one answer. Enumerable, so a copy of the record —
// the API's listing — carries it like any other realm's.
Object.defineProperty(DEFAULT_REALM, 'domain', {
  enumerable: true,
  get: function () {
    return normalizeDomain(config.value('global.domain'));
  }
});

// ---------------------------------------------------------------------------
// A REALM'S DOMAIN (2026-09-18), AND WHAT IT IS THE BASE OF.
//
// Every realm carries a DNS domain — `iyasec.io`, `dev.iyasec.io`,
// `craptastic.net` — and it is the root of every NAME the realm invents: its
// directory tree (RFC 2247: `dc=iyasec,dc=io`), its Kerberos realm, its
// SPIFFE trust domain, the URNs its identity providers call themselves, and
// the mail address a development-mode person is given. It is NOT the root of
// any ADDRESS: where the realm is reached — `oauth2.issuer`, `did:web`,
// `webauthn.rpId`, the TLS listener's names — is the host a request arrived
// on, and a domain an operator typed says nothing about which hosts this
// process answers at. That is the one rule that decides what follows the
// domain, and it is rcbj's.
//
// **FIXED WHEN THE REALM IS CREATED**, like the id and for a sharper reason:
// the domain is inside every DN in the realm's directory, every SPIFFE ID its
// authority minted and every principal name its KDC salted a key with, so
// changing it would be a rename of everything the realm holds. Delete and
// create again instead; `update()` refuses (STS-CORE-0100's neighbour, 0101).
//
// **UNIQUE, AND NESTING IS ALLOWED.** Two realms with one domain would be two
// directories claiming one naming context. `dev.iyasec.io` beside `iyasec.io`
// is a different case and a deliberate one — Active Directory's child domain —
// and it works because each realm's directory is a STORE of its own: the LDAP
// socket routes a DN to the realm with the deepest base containing it, so a
// subtree search from `dc=iyasec,dc=io` is answered from that realm's store
// and cannot see an entry of `dc=dev,dc=iyasec,dc=io`.
//
// **OMITTED, IT IS `<id>.<the default realm's domain>`**, which is exactly the
// base DN every realm had before domains existed (`dc=acme,dc=example,dc=com`)
// — so a caller that creates a realm by id alone gets the tree it always got.
// ---------------------------------------------------------------------------
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// Lower-case, no trailing dot, and an internationalised name in its ASCII
// (A-label) form, which is the only form a DN, a principal name or a SPIFFE ID
// can carry. `domainToASCII()` answers '' for something that is not a domain,
// and that empty string is what validateDomain() then refuses.
/**
 * Normalises a DNS domain: trimmed, lower case, no trailing dot, and an
 * internationalised name in its A-label form.
 *
 * @param raw - the domain as given
 * @returns the normalised domain, or `''`
 */
function normalizeDomain(raw) {
  log.debug("Entering normalizeDomain().");
  const text = String(raw == null ? '' : raw).trim().replace(/\.$/, '');
  if (!text) {
    log.debug("Leaving normalizeDomain(). Empty.");
    return '';
  }
  // Only a name with a non-ASCII character needs converting; the conversion
  // also lower-cases, which is the other half of normalising.
  const ascii = /[^\x00-\x7f]/.test(text) ? url.domainToASCII(text) : text;
  log.debug("Leaving normalizeDomain().");
  return String(ascii || text).toLowerCase();
}

/**
 * Checks a realm's domain: a DNS name of at least two labels, not already
 * another realm's. A domain nested inside another realm's is allowed.
 *
 * @param domain - the normalised domain
 * @param id - the realm it is for, which may already hold it
 * @returns the error sentences, empty when it is acceptable
 */
function validateDomain(domain, id) {
  log.debug("Entering validateDomain(). " + domain);
  const errors = [];
  const labels = String(domain || '').split('.');
  const shaped = !!domain && domain.length <= 253 && labels.length >= 2 &&
    labels.every(function (label) {
      return DOMAIN_LABEL.test(label);
    }) &&
    !/^[0-9]+$/.test(labels[labels.length - 1]);
  if (!shaped) {
    errors.push('A realm\'s domain is a DNS name of at least two labels — ' +
                'iyasec.io, dev.iyasec.io — each letters, digits and ' +
                'hyphens of at most 63 characters, with a top-level label ' +
                'that is not all digits. "' + String(domain || '') +
                '" is not.');
    firstCode(errors, 'STS-CORE-0099');
    log.debug("Leaving validateDomain(). Not a domain.");
    return errors;
  }
  const holders = [DEFAULT_REALM].concat(Array.from(realms.values()))
    .filter(function (realm) {
      return realm.id !== id && realm.domain === domain;
    });
  if (holders.length) {
    errors.push('The domain "' + domain + '" is already the "' +
                holders[0].id + '" realm\'s' +
                (holders[0].id === DEFAULT_ID ? ' (global.domain)' : '') +
                '. Two realms with one domain would be two directories ' +
                'claiming one naming context. A domain INSIDE another ' +
                'realm\'s — dev.' + domain + ' — is allowed.');
    firstCode(errors, 'STS-CORE-0100');
  }
  log.debug("Leaving validateDomain().");
  return errors;
}

// The domain of a realm, by record or by id. The default realm's is
// `global.domain`; an unknown id answers ''.
/**
 * Returns a realm's DNS domain; the default realm's is `global.domain`.
 *
 * @param realmOrId - a realm record or id; the default realm when empty
 * @returns the domain, or `''` for an unknown id
 */
function domainOf(realmOrId) {
  log.debug("Entering domainOf().");
  const realm = typeof realmOrId === 'string' || !realmOrId
    ? (!realmOrId || realmOrId === DEFAULT_ID ? DEFAULT_REALM
                                              : realms.get(realmOrId))
    : realmOrId;
  log.debug("Leaving domainOf().");
  return realm ? String(realm.domain || '') : '';
}

// THE ADDRESS A DEVELOPMENT-MODE PERSON IS INVENTED, in the AMBIENT realm's
// domain: `alice@iyasec.io`. One function because four modules invent one and
// a fifth MATCHES them (`ssf/ssf_receivers.ts`), and an invention and its
// matcher reading two domains is a receiver that never recognises anybody.
// It was `@sts.example` in two of them and `@example.com` in three until
// 2026-09-18. A name that is already an address is returned as it is.
/**
 * Invents a development-mode mail address in the ambient realm's domain.
 *
 * @param name - a user name; one that is already an address is returned
 *   as it is
 * @returns the address
 */
function inventedMailOf(name) {
  log.debug("Entering inventedMailOf().");
  const text = String(name == null ? '' : name);
  log.debug("Leaving inventedMailOf().");
  return text.indexOf('@') > 0 ? text : text + '@' + domainOf(current());
}

// RFC 2247 section 2: one `dc=` RDN per label, in the domain's own order.
/**
 * Turns a DNS domain into a base DN, one `dc=` RDN per label (RFC 2247).
 *
 * @param domain - the domain
 * @returns the DN
 */
function baseDnOfDomain(domain) {
  log.debug("Entering baseDnOfDomain().");
  log.debug("Leaving baseDnOfDomain().");
  return String(domain || '').split('.').filter(Boolean)
    .map(function (label) {
      return 'dc=' + label;
    }).join(',');
}

// The base DN of a realm's directory: the one place a realm becomes a DN.
// `ldap/ldap_server.js`'s `realmBaseDn()` answers through this, and so does
// every reader that has no directory in its process (`pki_revocation.js`'s
// distribution points above all, whose DN is inside a certificate and must be
// the same whether or not this process holds the tree).
/**
 * Returns the base DN of a realm's directory, from its domain.
 *
 * @param realmOrId - a realm record or id
 * @returns the DN
 */
function baseDnOf(realmOrId) {
  log.debug("Entering baseDnOf().");
  log.debug("Leaving baseDnOf().");
  return baseDnOfDomain(domainOf(realmOrId));
}

// id -> realm record. Insertion-ordered, which is the order the console lists
// them in; the default realm is prepended by list() rather than held here.
const realms = new Map();

// ---------------------------------------------------------------------------
// The ambient realm. `undefined` outside a request — which is every line of
// module loading, every timer and every socket handler that has not entered a
// realm — and `current()` answers the default realm there, so a module that
// reads a setting at require time gets exactly what it got before.
// ---------------------------------------------------------------------------
const als = new AsyncLocalStorage();

/**
 * Returns the ambient realm, or the default realm outside any.
 *
 * @returns the realm record
 */
function current() {
  log.debug("Entering current().");
  log.debug("Leaving current().");
  return als.getStore() || DEFAULT_REALM;
}

/**
 * Returns the ambient realm's id.
 *
 * @returns the id; `default` outside any realm
 */
function currentId() {
  log.debug("Entering currentId().");
  log.debug("Leaving currentId().");
  return current().id;
}

/**
 * Tells whether a realm is the default one.
 *
 * @param realm - the realm record; the ambient realm when omitted
 * @returns true for the default realm
 */
function isDefault(realm) {
  log.debug("Entering isDefault().");
  log.debug("Leaving isDefault().");
  return (realm || current()).id === DEFAULT_ID;
}

// The record `run()` and `bind()` store. An object is the record the caller
// already holds. A missing value or `default` is the built-in realm. A known
// id is that realm's record. Anything else keeps the id the caller named and
// carries empty overrides.
//
// The context has to hold a RECORD. #1360's certificate-trust counters passed
// the id string (`common/certificate_trust.ts`). A string is truthy, so
// `current()` returned it, `current().id` was undefined, and the flush that
// `counts.set` armed kept that context. Its read of `persistence.minted`
// then threw TypeError on `realm.overrides` (STS-STORE-0002) and retried
// forever, so every later write answered 503. The same string made
// `noteWrite()` journal the count against the default realm. An unknown id
// is not filed there either: those rows belong to the name the caller used.
function asRealm(realm) {
  log.debug("Entering asRealm().");
  if (realm && typeof realm === 'object') {
    log.debug("Leaving asRealm().");
    return realm;
  }
  if (!realm || realm === DEFAULT_ID) {
    log.debug("Leaving asRealm().");
    return DEFAULT_REALM;
  }
  const found = get(String(realm));
  if (found) {
    log.debug("Leaving asRealm().");
    return found;
  }
  log.debug("Leaving asRealm(). Unknown id.");
  return { id: String(realm), overrides: {} };
}

// Run `fn` with `realm` as the ambient realm, for `fn` and for everything it
// awaits, schedules or calls back into. The return value is fn's. `realm`
// may be the record or its id; see `asRealm()`.
/**
 * Runs a function with a realm ambient, for it and everything it awaits or
 * schedules.
 *
 * @param realm - the realm record or its id; the default realm when omitted
 * @param fn - the function to run
 * @returns what `fn` returns
 */
function run(realm, fn) {
  log.debug("Entering run().");
  const record = asRealm(realm);
  log.debug("Leaving run().");
  return als.run(record, fn);
}

// The same thing as a wrapper, for the callback-shaped surfaces — an LDAP
// handler, a gRPC method, a datagram listener — that are handed a function
// rather than being called inside one. The id is resolved when the callback
// runs, so a listener wrapped before that realm exists finds the record.
/**
 * Wraps a callback so that it always runs with a realm ambient.
 *
 * @param realm - the realm record or its id; the default realm when omitted
 * @param fn - the callback
 * @returns the wrapped callback
 */
function bind(realm, fn) {
  log.debug("Entering bind().");
  log.debug("Leaving bind().");
  return function () {
    const args = arguments;
    const self = this;
    return als.run(asRealm(realm), function () {
      return fn.apply(self, args);
    });
  };
}

// ---------------------------------------------------------------------------
// IS ANY OF THIS SWITCHED ON?
//
// False when nobody has defined a realm, and the whole file is then inert: the
// middleware strips nothing, baseUrlOf() appends nothing, the stores below hand
// out one partition, and `helpers.STS` is one key. That is what makes "a
// service with only the default realm behaves exactly as it did" a property of
// one predicate rather than a claim spread over twenty files.
//
// `realms.enabled` can turn it off with realms defined, which is what an
// operator reaches for when a realm is answering something it should not: the
// definitions stay, the paths stop working, and nothing has to be deleted to
// find out whether a realm is the reason for something.
// ---------------------------------------------------------------------------
/**
 * Tells whether realms are switched on: some realm is defined and
 * `realms.enabled` is set.
 *
 * @returns true when active; when false nothing is stripped or partitioned
 */
function active() {
  log.debug("Entering active().");
  log.debug("Leaving active().");
  return realms.size > 0 && config.value('realms.enabled');
}

// ---------------------------------------------------------------------------
// THE PATH PREFIX.
//
// `/realm/<id>` by default. The segment is a setting rather than a constant
// because `realm` is a word an operator may already be using for something in
// front of this service — and because setting it to the empty string gives the
// bare `/<id>/oauth2/token` shape, which is what somebody porting a client from
// a product that spells it that way will want. The empty form is NOT the
// default, and the reason is the collision: with no segment, a realm called
// `admin` or `oauth2` would shadow this service's own routes. `validateId()`
// refuses those names in either form, so the collision cannot be created; the
// segment is still what makes it impossible rather than merely refused.
// ---------------------------------------------------------------------------
/**
 * Returns the path segment realms are found under (`realms.pathSegment`),
 * without slashes.
 *
 * @returns the segment, possibly empty
 */
function pathSegment() {
  log.debug("Entering pathSegment().");
  log.debug("Leaving pathSegment().");
  return String(config.value('realms.pathSegment') || '').replace(/^\/+|\/+$/g,
                                                                  '');
}

/**
 * Returns a realm's path prefix, such as `/realm/acme`.
 *
 * @param realm - the realm record; the ambient realm when omitted
 * @returns the prefix; `''` for the default realm or when realms are off
 */
function prefixOf(realm) {
  log.debug("Entering prefixOf().");
  const r = realm || current();
  if (r.id === DEFAULT_ID || !active()) {
    log.debug("Leaving prefixOf().");
    return '';
  }
  const segment = pathSegment();
  log.debug("Leaving prefixOf().");
  return '/' + (segment ? segment + '/' : '') + r.id;
}

// The prefix of whatever realm is ambient. THE function every URL builder
// wants, and the reason `baseUrlOf()` could absorb this for eighty callers.
/**
 * Returns the ambient realm's path prefix.
 *
 * @returns the prefix, `''` in the default realm
 */
function currentPrefix() {
  log.debug("Entering currentPrefix().");
  log.debug("Leaving currentPrefix().");
  return prefixOf(current());
}

// A root-relative path, in the current realm. Root-relative and absolute URLs
// alike pass through untouched — an absolute one names a host, and this service
// is not entitled to put its own realm into somebody else's URL.
/**
 * Puts a root-relative path in the ambient realm.
 *
 * An absolute URL, or a path already prefixed, is returned unchanged.
 * @param path - the path
 * @returns the path with the realm's prefix
 */
function href(path) {
  log.debug("Entering href().");
  const prefix = currentPrefix();
  if (!prefix || typeof path !== 'string' || path.charAt(0) !== '/') {
    log.debug("Leaving href().");
    return path;
  }
  // Already prefixed. A caller that built a URL out of baseUrlOf() and then
  // handed it here would otherwise get /realm/acme/realm/acme/oauth2/token,
  // and the symptom is a 404 a long way from the second call.
  if (path === prefix || path.indexOf(prefix + '/') === 0) {
    log.debug("Leaving href().");
    return path;
  }
  log.debug("Leaving href().");
  return prefix + path;
}

// ---------------------------------------------------------------------------
// MATCHING A PATH.
//
// Returns `{ realm, rest }` when the path opens with a defined realm's prefix,
// and null otherwise — including for a path that opens with the SEGMENT and an
// undefined realm. That case deliberately falls through to Express's own 404
// rather than being answered here: `Cannot GET /realm/nope/oauth2/token` is
// what this repository's own tests/protocol/sts_metadata.js uses to tell an
// unrouted path from an endpoint legitimately answering 404, and a prettier
// refusal for unknown realms would break that distinction for every path under
// the segment. `GET /realms` is where somebody finds out what the realms
// actually are.
// ---------------------------------------------------------------------------
/**
 * Finds the realm a path opens with, by its prefix or in the EST label
 * position.
 *
 * An undefined realm answers null, so the path falls through to express's
 * 404.
 * @param pathname - the request path
 * @returns `{ realm, rest }` (with `form: 'est-label'` for the EST form), or
 *   null
 */
function matchPath(pathname) {
  log.debug("Entering matchPath().");
  if (!active()) {
    log.debug("Leaving matchPath().");
    return null;
  }
  const segment = pathSegment();
  let head = String(pathname || '');
  if (segment) {
    if (head.indexOf('/' + segment + '/') !== 0) {
      log.debug("Leaving matchPath(). Asking the EST label position.");
      return matchEstLabel(head);
    }
    head = head.slice(segment.length + 1);
  }
  // head is now "/<id>..." — take one segment of it.
  const slash = head.indexOf('/', 1);
  const id = (slash < 0 ? head.slice(1) : head.slice(1, slash));
  const realm = realms.get(id);
  if (!realm) {
    log.debug("Leaving matchPath(). Asking the EST label position.");
    return segment ? null : matchEstLabel(String(pathname || ''));
  }
  const rest = slash < 0 ? '/' : head.slice(slash);
  log.debug("Leaving matchPath().");
  return { realm: realm, rest: rest || '/' };
}

// ---------------------------------------------------------------------------
// THE SECOND WAY A PATH NAMES A REALM: THE EST LABEL (#251, rcbj's decision
// on #209, 2026-09-26).
//
// RFC 7030's paths are under a WELL-KNOWN URI, which RFC 8615 puts at the root
// of the origin, and an EST client is configured with a host, a port and at
// most ONE label: libest's estclient builds
// `https://host:port/.well-known/est[/<label>]/<operation>` and nothing else,
// and refuses a label containing a slash. So `/realm/<id>/.well-known/est` —
// which is where the prefix puts a realm's EST — is a path no RFC 7030 client
// can be told. The label position can be: `/.well-known/est/<realm>/<op>`
// enters `<realm>` exactly as `/realm/<realm>/.well-known/est/<op>` does, and
// `/.well-known/est/<realm>/<label>/<op>` names a profile inside it for a
// client that can send two segments.
//
// **IT IS ENTERED HERE, IN THE ONE PLACE THAT ENTERS A REALM**, by the same
// middleware (`common/app.js`'s `enterRealm`) that strips the prefix, and the
// rest is rewritten to `/.well-known/est/<op>` so `est/est.ts` knows nothing
// about realms — the whole design's trick. A request worker runs the same
// middleware on the same `originalUrl` and derives the same realm.
//
// **A LABEL AND A REALM MAY NOT SHARE A NAME**, and the rule chosen is the
// refusal rather than a two-segment realm-label pair ONLY, because the pair is
// what estclient cannot send: a realm reachable by the label form must be
// nameable by ONE segment, so that segment must mean one thing. So
// `validateId()` refuses a realm called by an EST label (every enrollment
// profile, issued or refused — STS-CORE-0107), and a realm that was created
// with such a name before this rule is never read here: the LABEL reading
// wins, so no URL that meant a profile yesterday means a realm today. That
// realm is still reached by its prefix.
//
// **ONE REALM OR NONE, NEVER A MIX**: this is asked only when the path does
// NOT open with the realm prefix. `/realm/a/.well-known/est/b/…` is realm a
// with a label `b`, and est.ts refuses a label that names a realm
// (STS-EST-0022) — as it does `/.well-known/est/a/b/…`. A realm is named once.
//
// The default realm is never entered this way (it has no prefix to be the
// equivalent of), and an unknown name is not a realm: it falls through to
// est.ts, whose answer for a label it does not know is 404.
// ---------------------------------------------------------------------------
const EST_BASE = '/.well-known/est/';

function estLabelOf(pathname) {
  log.debug("Entering estLabelOf().");
  const path = String(pathname || '');
  if (path.indexOf(EST_BASE) !== 0) {
    log.debug("Leaving estLabelOf(). Not an EST path.");
    return null;
  }
  const after = path.slice(EST_BASE.length);
  const slash = after.indexOf('/');
  // A label is followed by an operation: `/.well-known/est/<x>` alone is the
  // unlabelled path's operation `<x>`, not a label.
  if (slash <= 0) {
    log.debug("Leaving estLabelOf(). No label.");
    return null;
  }
  log.debug("Leaving estLabelOf().");
  return { label: after.slice(0, slash), rest: after.slice(slash) };
}

/**
 * Tells whether a name is an EST enrollment label, which a realm may not
 * be called.
 *
 * @param name - the name
 * @returns true when it is a label
 */
function isEstLabel(name) {
  log.debug("Entering isEstLabel().");
  log.debug("Leaving isEstLabel().");
  return enrollmentProfiles.EST_LABELS.indexOf(String(name)) >= 0;
}

function matchEstLabel(pathname) {
  log.debug("Entering matchEstLabel().");
  const found = estLabelOf(pathname);
  if (!found || isEstLabel(found.label)) {
    log.debug("Leaving matchEstLabel(). Not a realm in the label position.");
    return null;
  }
  const realm = realms.get(found.label);
  if (!realm) {
    log.debug("Leaving matchEstLabel(). No such realm.");
    return null;
  }
  log.debug("Leaving matchEstLabel(). Realm " + realm.id + ".");
  return { realm: realm, rest: EST_BASE.slice(0, -1) + found.rest,
           form: 'est-label' };
}

// The label-form address of the ambient realm's EST server, for the pages
// and documents that show one: `/.well-known/est/<id>`, or null in the
// default realm (which has no other form) and in a realm whose id is a label.
/**
 * Returns the label-form address of a realm's EST server,
 * `/.well-known/est/<id>`.
 *
 * @param realm - the realm record; the ambient realm when omitted
 * @returns the path, or null for the default realm or a realm whose id is a
 *   label
 */
function estLabelPath(realm) {
  log.debug("Entering estLabelPath().");
  const r = realm || current();
  if (!r || r.id === DEFAULT_ID || isEstLabel(r.id)) {
    log.debug("Leaving estLabelPath(). None.");
    return null;
  }
  log.debug("Leaving estLabelPath().");
  return EST_BASE + r.id;
}

// ---------------------------------------------------------------------------
// COULD THIS PATH NAME A REALM THIS PROCESS HAS NOT HEARD OF YET? (2026-09-14,
// #46)
//
// True when the path opens with the realm prefix and an id that is a valid
// realm id and is not defined here. `common/app.js`'s realm middleware asks it
// before letting such a path fall through to Express's 404, because on an
// active-active node "not defined here" can mean "defined on the other node a
// moment ago": a realm created on node A answered 404 on node B's first
// request two times in six, since the realm middleware runs before the cluster
// barrier that would have applied the realm. The middleware catches up and
// matches again; this only says when that is worth a round trip.
//
// Deliberately NOT `realms.enabled`-and-`active()` gated like matchPath(): a
// node whose FIRST realm is the one being created elsewhere has no realms, so
// `active()` is false there until it catches up — which is exactly the case.
//
// **WITH AN EMPTY `realms.pathSegment` EVERY PATH OPENS "/<id>"**, so the first
// segment of every registered route is excluded (the same list realm creation
// refuses, read from the router once and kept: routes are all registered
// before the first request) — or every mistyped path would be a barrier.
// ---------------------------------------------------------------------------
let routePrefixes = null;

/**
 * Tells whether a path could name a realm this process has not heard of
 * yet, so that the caller catches up before answering 404.
 *
 * @param pathname - the request path
 * @returns true when it opens with a valid, undefined realm id
 */
function unknownRealmPath(pathname) {
  log.debug("Entering unknownRealmPath().");
  if (!config.value('realms.enabled')) {
    log.debug("Leaving unknownRealmPath(). Realms are off.");
    return false;
  }
  const segment = pathSegment();
  let head = String(pathname || '');
  // The EST label position names a realm too (#251, `matchEstLabel()`), and a
  // realm created on another node a moment ago is as absent there.
  const est = estLabelOf(head);
  if (est && ID_PATTERN.test(est.label) && !isEstLabel(est.label) &&
      !realms.has(est.label) && est.label !== DEFAULT_ID) {
    log.debug("Leaving unknownRealmPath(). Possibly a realm not yet here, " +
              "in the EST label position.");
    return true;
  }
  if (segment) {
    if (head.indexOf('/' + segment + '/') !== 0) {
      log.debug("Leaving unknownRealmPath(). No realm prefix.");
      return false;
    }
    head = head.slice(segment.length + 1);
  }
  const slash = head.indexOf('/', 1);
  const id = slash < 0 ? head.slice(1) : head.slice(1, slash);
  if (!ID_PATTERN.test(id) || realms.has(id) || id === DEFAULT_ID) {
    log.debug("Leaving unknownRealmPath(). Not an unknown realm id.");
    return false;
  }
  if (!segment) {
    if (!routePrefixes) {
      routePrefixes = new Set(reserved().map(function (one) {
        return String(one).toLowerCase();
      }));
    }
    if (routePrefixes.has(id)) {
      log.debug("Leaving unknownRealmPath(). A route, not a realm.");
      return false;
    }
  }
  log.debug("Leaving unknownRealmPath(). Possibly a realm not yet here.");
  return true;
}

// ---------------------------------------------------------------------------
// READING THE REGISTRY.
// ---------------------------------------------------------------------------
/**
 * Looks up a realm by id.
 *
 * @param id - the id; the default realm when empty or `default`
 * @returns the realm record, or null
 */
function get(id) {
  log.debug("Entering get().");
  if (!id || id === DEFAULT_ID) {
    log.debug("Leaving get().");
    return DEFAULT_REALM;
  }
  log.debug("Leaving get().");
  return realms.get(String(id)) || null;
}

// Every realm, the default one first. It is prepended rather than stored so
// that it cannot be edited out of the table by anything that iterates.
/**
 * Lists every realm, the default one first.
 *
 * @returns the realm records
 */
function list() {
  log.debug("Entering list().");
  log.debug("Leaving list().");
  return [DEFAULT_REALM].concat(Array.from(realms.values()));
}

/**
 * Counts the realms, the default one included.
 *
 * @returns the count
 */
function count() {
  log.debug("Entering count().");
  log.debug("Leaving count().");
  return realms.size + 1;
}

// ---------------------------------------------------------------------------
// WHAT A REALM MAY BE CALLED.
//
// The id is a PATH SEGMENT, a store key and half of an issuer identifier, so it
// is deliberately narrower than a name: lower-case, digits and hyphens, and it
// must start with a letter or a digit. Everything a person wants to read is in
// `name` and `description`, which are free text.
//
// The reserved list is the one that has already cost something in this
// codebase's shape: with `realms.pathSegment` set to empty, a realm called
// `admin` would shadow the console and a realm called `oauth2` would shadow the
// authorization server — and the shadowing would be silent, because the realm
// middleware runs BEFORE the router. It is refused whatever the segment is set
// to, because the segment is runtime-settable: a realm created under a segment
// and legal there would otherwise become a shadow the moment somebody cleared
// it, and the failure would arrive as "the console stopped existing".
// ---------------------------------------------------------------------------
const ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,30}$/;

// The first segment of every route this service actually has, DERIVED FROM THE
// LIVE ROUTER rather than typed, so that a protocol family added tomorrow
// protects itself without anybody remembering to add it to a list here.
//
// It is a FUNCTION app.js installs rather than an array it hands over, and the
// timing is the whole reason: app.js is loaded before a single protocol module
// registers anything — it has to be, since middleware only applies to routes
// added after it — so an array captured there would be empty. A realm is
// created long after startup, so asking the router at that moment is asking it
// when the answer is complete. It is the same decision /admin/sts-metadata
// makes about the same data, and for the same reason.
let reservedProvider = function () {
  log.debug("Entering reservedProvider().");
  log.debug("Leaving reservedProvider().");
  return [];
};

/**
 * Installs what reports the first segment of every route, which a realm id
 * may not be; `app.js` installs it.
 *
 * @param provider - a function answering the segments, or an array of them
 */
function reserve(provider) {
  log.debug("Entering reserve().");
  reservedProvider = typeof provider === 'function'
    ? provider
    : function () { return provider || []; };
  log.debug("Leaving reserve().");
}

/**
 * Returns the route segments a realm id may not be.
 *
 * @returns the segments; empty when the router could not be read
 */
function reserved() {
  log.debug("Entering reserved().");
  let paths = [];
  try {
    paths = reservedProvider() || [];
  } catch (e) {
    // The router is a private member of express and this is the one place that
    // walks it for a REFUSAL rather than for a report. An express that changed
    // shape must not stop a realm from being created — it must stop the
    // refusal being silent, which is what this line does.
    log.warn(errorCodes.tag('STS-CORE-0017') +
             'realms: could not read the router to reserve realm ids: ' +
             e.message);
  }
  log.debug("Leaving reserved().");
  return paths;
}

/**
 * Checks a realm id: its shape, and that it names no route, EST label or
 * the default realm.
 *
 * @param id - the proposed id
 * @returns the error sentences, empty when it is acceptable
 */
function validateId(id) {
  log.debug("Entering validateId().");
  const errors = [];
  const value = String(id == null ? '' : id);
  if (!ID_PATTERN.test(value)) {
    errors.push('A realm id is lower-case letters, digits and hyphens, ' +
                'starts with a letter or a digit and is at most 31 ' +
                'characters. "' + value + '" is not.');
    firstCode(errors, 'STS-CORE-0009');
    log.debug("Leaving validateId().");
    return errors;
  }
  if (value === DEFAULT_ID) {
    errors.push('"' + DEFAULT_ID + '" is the built-in realm and cannot be ' +
                                   'redefined.');
    firstCode(errors, 'STS-CORE-0010');
  }
  if (reserved().indexOf(value) >= 0) {
    errors.push('"' + value + '" is the first segment of a path this service ' +
                'already serves. A realm may not be called that, whatever ' +
                'realms.pathSegment is set to, because clearing that setting ' +
                'would make the realm shadow the endpoint.');
    firstCode(errors, 'STS-CORE-0011');
  }
  if (isEstLabel(value)) {
    errors.push('"' + value + '" is an EST label (a certificate profile), ' +
                'and /.well-known/est/<realm>/ reaches a realm through the ' +
                'same path position as /.well-known/est/<label>/ reaches a ' +
                'profile. A realm may not be called by a label\'s name, so ' +
                'that one segment always means one thing.');
    firstCode(errors, 'STS-CORE-0107');
  }
  if (realms.has(value)) {
    errors.push('A realm called "' + value + '" is already defined.');
    firstCode(errors, 'STS-CORE-0012');
  }
  log.debug("Leaving validateId().");
  return errors;
}

// ---------------------------------------------------------------------------
// WRITING THE REGISTRY.
//
// Every refusal comes back as a LIST OF STRINGS rather than a thrown error,
// which is the shape config.js chose and for the same reason: both callers —
// the console's form handler and the management API — have to turn it into a
// reply rather than a stack trace.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A NEW REALM IS BORN WITH ITS OWN NAMES FOR THE THINGS THAT ARE NAMES.
//
// Six settings in this service are IDENTIFIERS rather than behaviour: the SAML
// 2.0 identity provider entityID, the SAML 1.1 providerID, the WS-Federation
// entityID, the WS-Trust token issuer, the SAML assertion issuer and the
// OpenID4VP verifier client id. Every one of them defaults to a fixed string,
// and two realms carrying one of those strings is not a configuration choice —
// it is two identity providers claiming one entityID, which is precisely the
// thing a service provider is entitled to refuse.
//
// So a realm is created with each of them made distinct — suffixed with its id
// until 2026-09-18, built from its DOMAIN since (below). THE OAUTH
// ISSUER IS DELIBERATELY NOT IN THIS LIST: `oauth2.issuer` defaults to empty,
// which means "name the base URL this request arrived on", and the base URL
// already carries the realm prefix — so it is realm-distinct without help, and
// pinning it here would take away the property that makes the same process
// answer correctly as localhost, as `sts` on a compose network and through a
// published port.
//
// THEY ARE ORDINARY SETTINGS ON THE REALM and are listed as such on
// /admin/realms, which is the whole reason this is done at creation rather than
// inside the six reads. An operator can see exactly what was chosen, change any
// of it, or unset it and go back to sharing the process's name — a realm
// deliberately impersonating another is a case worth being able to build on a
// mock. What a derivation buried in a getter would give instead is six values
// that cannot be seen and cannot be changed.
//
// ~~`krb5.realm` IS NOT HERE~~ — IT IS SINCE 2026-09-18. It was left out on
// 2026-09-15 because rcbj chose that the operator NAMES a realm's Kerberos
// realm rather than this inventing `ACME.EXAMPLE.COM`; the realm's DOMAIN is
// now exactly that naming, done once, so the upper-cased domain is seeded (see
// its row below). Kerberos is still created OFF — SEEDED_FOR_REALM below.
// ---------------------------------------------------------------------------
// **SINCE 2026-09-18 THEY ARE BUILT FROM THE REALM'S DOMAIN**, not from the
// process's value with the id stuck on. The rule the list exists for is
// unchanged — two realms may not share an identifier — and a unique domain
// now carries it: `urn:iyasec.io:idp` and `urn:dev.iyasec.io:idp` are
// distinct because the domains are. `oid4vp.clientId` is a client id rather
// than a name in a domain, and keeps the id suffix it always had.
//
// THE FIVE SAML, WS-TRUST AND WS-FEDERATION NAMES WERE SEEDED HERE until #523
// (2026-10-08) — `urn:<domain>:idp`, `urn:<domain>:idp:saml11` and
// `urn:<domain>:sts`. Every one of them is the realm's OAuth issuer now
// (`common/issuer_names.ts`), which is already distinct per realm by its
// prefix, so there is nothing left to seed.
//
// `from(domain, id, base)` answers the seeded value; `base` is the process's
// own value, read outside any realm.
const NAMED_BY_REALM = [
  { key: 'oid4vp.clientId', from: function (domain, id, base) {
    return base ? String(base) + '-' + id : '';
  } },
  // ---------------------------------------------------------------------
  // **THE SPIFFE TRUST DOMAIN (2026-09-12) IS THE REALM'S DOMAIN ITSELF**
  // since 2026-09-18. It belongs on this list for the list's own reason: a
  // trust domain is the authority part of every SPIFFE ID an issuing
  // authority mints, so two realms sharing one are two authorities claiming
  // one name. Until the domain existed it was `<id>.<the process's trust
  // domain>` — rcbj's COMMON ROOT with a unique issuer under it — and the
  // realm's domain is now that unique name, chosen rather than composed.
  { key: 'spiffe.trustDomain', from: function (domain) {
    return domain;
  } },
  // ---------------------------------------------------------------------
  // **AND THE KERBEROS REALM, UPPER-CASED (2026-09-18).** Until then the
  // operator had to name it before a realm's Kerberos could be turned on
  // (STS-KRB-0123), because nothing here could choose a name that was the
  // operator's rather than an invention. The domain IS the operator's choice
  // — `IYASEC.IO` is what RFC 4120 section 6.1's convention makes of
  // `iyasec.io` — so it is seeded, and still refused if another realm, or the
  // development partner realm the default realm answers as, already answers
  // to it (kerberosOverrideProblem()).
  // Clearing it on the realm brings the 0123 refusal back.
  { key: 'krb5.realm', from: function (domain) {
    return domain.toUpperCase();
  } }
  // NOT `krb5.servicePrincipal`: its host is where the service is REACHED,
  // which is an address, and `krb5_principals.js`'s `servicePrincipalFor()`
  // already derives `HTTP/web.<the realm's Kerberos domain>` — the domain,
  // lower-cased — wherever the process's value is the shipped default, and
  // leaves a value an operator set alone (kerberos/CLAUDE.md).
];

// ---------------------------------------------------------------------------
// AND THE THINGS A REALM MUST NOT INHERIT AT ALL (2026-09-12).
//
// A second list, because it is a different claim. The one above is about
// names that must be DISTINCT; this is about defaults that must be OFF — a
// realm is created without the SPIFFE protocol, at rcbj's instruction and for
// a reason the seeded names do not carry:
//
//   * a realm's SPIFFE is not one more view onto a shared surface. Turning it
//     on BINDS SOCKETS — a Workload API and a SPIRE Server API of that realm's
//     own, on an address of its own — and a realm that bound two listeners
//     merely by existing would make `POST /admin-api/realms/create` an
//     operation that opens ports, which is not what anybody asking for a realm
//     is asking for;
//   * and what comes out of those sockets is a CREDENTIAL another service will
//     believe, issued by an authority that attests nothing. The service-wide
//     posture is that this is deliberate and said out loud on every SPIFFE
//     surface; making it the automatic consequence of creating a realm would
//     be that posture arrived at by nobody.
//
// The default realm is untouched: `spiffe.enabled` defaults to true for the
// process, which is the service this repository has always been.
//
// THE SOCKET PATHS ARE HERE FOR A THIRD REASON, and it is the plainest one in
// this file: two processes cannot bind one Unix socket path, and neither can
// two realms. A realm that inherited `/tmp/spire-agent/public/api.sock` would
// fail to bind, or — worse, on a stale socket — would take it away from the
// realm that had it.
// ---------------------------------------------------------------------------
//
// **AND THE TCP LISTENERS AND THE ADMINISTRATORS ARE HERE FOR A FOURTH
// (2026-09-12).** A realm seeded only its socket paths, so it inherited the
// default realm's `spiffe.workloadPort` (8092), `spiffe.serverPort` (8181) and
// `spiffe.grpcHost` (0.0.0.0) — addresses the default realm is already
// listening on. Turning a realm's SPIFFE on therefore produced two refused
// binds every time, explained by `spiffe_server.js`'s refusal but reached by
// nobody's choice. Two ways out were considered:
//
//   * DISTINCT PORTS per realm. Rejected: `spiffe/CLAUDE.md` argues that a
//     realm is told apart by an ADDRESS with the ports unchanged, so a client
//     configured for :8092 reaches every realm where it expects to — and there
//     is no port this file could pick that is guaranteed free on the host.
//   * THE TCP LISTENERS OFF (port 0) until an operator gives the realm an
//     address. TAKEN. This file cannot know which addresses this machine has,
//     so it cannot choose one; what it can do is not bind the one address it
//     knows is taken. A realm turned on gets its two Unix sockets, which work,
//     and the SPIRE Server API — the network-reachable administrative surface
//     that mints credentials — is opened on TCP only by somebody deciding to:
//     set `spiffe.grpcHost` to an address of the realm's own and the two ports
//     back to 8092 / 8181 on the realm.
//
// `spiffe.adminIds` is seeded EMPTY for the same kind of reason: the process's
// list names SPIFFE IDs in the DEFAULT realm's trust domain, and a realm is a
// different trust domain. None of those ids could verify there — nothing in
// the realm signs them — so inheriting the list granted nothing, but it
// published administrators on `/realm/<id>/spiffe` who are not administrators
// of anything in it. `keepEmpty` is what lets an empty value be seeded at all.
//
// **`krb5.enabled` IS SEEDED OFF FOR THE SPIFFE REASON (2026-09-15).** A
// realm's Kerberos is a KDC of its own on the shared port 88, routed on the
// realm name in each request, and what it issues is a ticket another service
// will believe — so it is not the automatic consequence of creating a realm
// either. The realm NAME is seeded from the domain since 2026-09-18 (it was
// left for the operator to name until then), and turning Kerberos on is still
// refused while the realm carries no `krb5.realm` of its own that no other
// realm has — which now takes clearing the seeded one. See
// `kerberosOverrideProblem()` below.
// ---------------------------------------------------------------------------
const SEEDED_FOR_REALM = [
  { key: 'krb5.enabled', value: function () {
    log.debug("Entering value().");
    log.debug("Leaving value().");
    return false;
  } },
  { key: 'spiffe.enabled', value: function () {
    log.debug("Entering value().");
    log.debug("Leaving value().");
    return false;
  } },
  { key: 'spiffe.workloadSocket', value: function (id) {
      log.debug("Entering value().");
      log.debug("Leaving value().");
      return socketPathFor('spiffe.workloadSocket', id);
    } },
  { key: 'spiffe.serverSocket', value: function (id) {
      log.debug("Entering value().");
      log.debug("Leaving value().");
      return socketPathFor('spiffe.serverSocket', id);
    } },
  { key: 'spiffe.workloadPort', value: function () {
    log.debug("Entering value().");
    log.debug("Leaving value().");
    return 0;
  } },
  { key: 'spiffe.serverPort', value: function () {
    log.debug("Entering value().");
    log.debug("Leaving value().");
    return 0;
  } },
  { key: 'spiffe.adminIds', value: function () {
    log.debug("Entering value().");
    log.debug("Leaving value().");
    return '';
  },
    keepEmpty: true },
  // THE SPIFFE BROKER ENDPOINT (#170) for both of the reasons above: its port
  // is the default realm's to bind, and its brokers name SPIFFE IDs another
  // trust domain vouched for, which authorize nothing in this one.
  { key: 'spiffe.brokerPort', value: function () {
    log.debug("Entering value().");
    log.debug("Leaving value().");
    return 0;
  } },
  { key: 'spiffe.brokers', value: function () {
    log.debug("Entering value().");
    log.debug("Leaving value().");
    return '';
  },
    keepEmpty: true }
];

// `/tmp/spire-agent/public/api.sock` for the default realm becomes
// `/tmp/spire-agent/public/acme/api.sock` for `acme` — the realm as a
// DIRECTORY rather than a suffix on the filename, because that is what SPIRE's
// own layout does with a second agent and because a client is pointed at a
// directory far more often than at a file.
function socketPathFor(key, id) {
  log.debug("Entering socketPathFor().");
  const base = run(DEFAULT_REALM, function () {
    return String(config.value(key) || '');
  });
  if (!base) {
    log.debug("Leaving socketPathFor().");
    return '';
  }
  const cut = base.lastIndexOf('/');
  if (cut < 0) {
    log.debug("Leaving socketPathFor().");
    return id + '-' + base;
  }
  log.debug("Leaving socketPathFor().");
  return base.slice(0, cut) + '/' + id + base.slice(cut);
}

function seededNames(id, domain) {
  log.debug("Entering seededNames(). id=" + id + " domain=" + domain);
  const out = {};
  NAMED_BY_REALM.forEach(function (row) {
    // Read OUTSIDE any realm — this runs from a request that arrived in some
    // other realm, and what is wanted is the process's value rather than that
    // realm's, or a realm created from inside `acme` would be named after it.
    const base = run(DEFAULT_REALM, function () {
      return config.value(row.key);
    });
    const value = row.from(domain, id, base);
    if (value) {
      out[row.key] = value;
    }
  });
  SEEDED_FOR_REALM.forEach(function (row) {
    const value = row.value(id);
    if (value === undefined || value === null) {
      return;
    }
    if (value !== '' || row.keepEmpty) {
      out[row.key] = value;
    }
  });
  log.debug("Leaving seededNames(). " + Object.keys(out).length + " name(s).");
  return out;
}

// The creation cap (#368). `count()` includes the default realm, and the
// value is read directly: 0 is not a legal setting, and `|| n` would hide a
// legal 0 if one were ever added. A restore does not call this — a registry
// that is already over the cap must still come back.
function refusedForCount() {
  log.debug("Entering refusedForCount().");
  const limit = config.value('realms.maxCount');
  const held = count();
  if (typeof limit === 'number' && held >= limit) {
    log.debug("Leaving refusedForCount(). Refused.");
    return errorCodes.mark({ ok: false, errors: [
      'This cluster already holds ' + held + ' trust realm(s), which is ' +
      'realms.maxCount (' + limit + '). The count includes the default ' +
      'realm. A service administrator raises the limit in the default ' +
      'realm — /admin/realms, or POST /admin-api/config/set with no realm ' +
      'prefix — and lowering it does not remove realms that already exist.'
    ] }, 'STS-CORE-0161');
  }
  log.debug("Leaving refusedForCount().");
  return null;
}

/**
 * Defines a realm, builds its stores and announces it.
 *
 * Its domain defaults to `<id>.<default realm's domain>`. A refusal is
 * `{ ok: false, errors }` carrying an error code.
 * @param spec - `{ id, name, description, domain, overrides, restored }`;
 *   `restored` marks a realm read back from the store or another process
 * @returns `{ ok: true, errors: [], realm }`, or a refusal
 */
// A realm's `name` and `description` are free text, and the registry's row
// is written in the flush that also carries the directory, so a NUL here
// stops every later write in the process (#1463). Refused at both doors; the
// sentence quotes nothing a caller sent.
function realmTextErrors(spec) {
  log.debug("Entering realmTextErrors().");
  const errors = [];
  ['name', 'description'].forEach(function (field) {
    if (config.unstorableText((spec || {})[field])) {
      errors.push('A realm\'s ' + field + ' may not hold a NUL character ' +
                  'or half of a surrogate pair.');
      firstCode(errors, 'STS-CORE-0171');
    }
  });
  log.debug("Leaving realmTextErrors(). " + errors.length);
  return errors;
}

// A STORED REALM'S OVERRIDES, EACH RE-CHECKED AS THE PROCESS-WIDE ONES ARE
// (2026-11-15, #39). `config.applyPersistedOverrides()` reports and skips a
// saved value that no longer passes its row. A realm's went whole through
// `checkOverrides()`, which refuses the REALM for one bad value, so a bound
// added to a row after the value was written — `saml2.assertionLifetimeMin`'s
// and `saml11.assertionLifetimeMin`'s `min: 1`, where 0 had been accepted and
// read as sixty — would cost a restored or replicated realm itself
// (persistence's STS-STORE-0007). For a realm read back (`restored`) or
// arriving from another process (`replicated`) the one value is reported
// under STS-CORE-0008 and left out, so the realm reads the row's default;
// the stored row is not rewritten. A write made here is still refused whole.
function restorableOverrides(id, overrides) {
  log.debug("Entering restorableOverrides(). id=" + id);
  const kept = {};
  const refused = [];
  Object.keys(overrides || {}).forEach(function (key) {
    // `true`: what the value IS, not what is beside it (run #300) — see
    // config.js's checkStoredOverride().
    const problem = checkRealmOverride(key, overrides[key], true);
    if (problem) {
      log.warn(errorCodes.tag('STS-CORE-0008') + 'realms: the saved ' +
               'override "' + key + '" of the realm "' + id + '" was not ' +
               'applied: ' + problem + ' It is left in the store.');
      refused.push(key);
      return;
    }
    kept[key] = overrides[key];
  });
  // So that no flush deletes it, and a clear can (#3127).
  config.noteRefusedStored(id, refused);
  log.debug("Leaving restorableOverrides().");
  return kept;
}

// The fields one realm row holds, each a key the persistence watcher notes
// as `id + NUL + field` (#1590). A drop is per field, so a create or a
// removal that names only the realm would refuse every other field's writer.
function fieldsHeld(realm) {
  log.debug("Entering fieldsHeld().");
  const fields = ['name', 'description'];
  if (realm && Number(realm.retiringSince) > 0) {
    fields.push('retiring');
  }
  Object.keys((realm && realm.overrides) || {}).forEach(function (key) {
    fields.push(key);
  });
  log.debug("Leaving fieldsHeld(). " + fields.length);
  return fields;
}

// Which of those fields `update()` actually changed. A retiring mark counts
// only when it is newly set, which is the only direction `markRetiring()`
// and a replicated update move it.
function listChangedFields(before, after) {
  log.debug("Entering listChangedFields().");
  const fields = [];
  if (String(before.name) !== String(after.name)) {
    fields.push('name');
  }
  if (String(before.description) !== String(after.description)) {
    fields.push('description');
  }
  if (Number(after.retiringSince) > 0 &&
      !(Number(before.retiringSince) > 0)) {
    fields.push('retiring');
  }
  const left = (before && before.overrides) || {};
  const right = (after && after.overrides) || {};
  const seen = {};
  Object.keys(left).forEach(function (key) {
    seen[key] = true;
  });
  Object.keys(right).forEach(function (key) {
    seen[key] = true;
  });
  Object.keys(seen).forEach(function (key) {
    if (JSON.stringify(left[key]) !== JSON.stringify(right[key])) {
      fields.push(key);
    }
  });
  log.debug("Leaving listChangedFields(). " + fields.length);
  return fields;
}

// The value one realm field holds now, kept before a write replaces it.
// Hot path when a request is in progress: no Entering/Leaving pair.
function rememberRealmField(realm, field) {
  if (!writeScope.active() || !realm) {
    return;
  }
  const key = String(field);
  if (key === 'name') {
    writeScope.remember('r', realm.id + '\u0000name',
                        { field: 'name', value: realm.name });
    return;
  }
  if (key === 'description') {
    writeScope.remember('r', realm.id + '\u0000description',
                        { field: 'description', value: realm.description });
    return;
  }
  if (key === 'retiring') {
    writeScope.remember('r', realm.id + '\u0000retiring',
                        { field: 'retiring', value: realm.retiringSince });
    return;
  }
  const had = Object.prototype.hasOwnProperty.call(realm.overrides || {},
                                                    key);
  const refused = config.isRefusedStored(realm.id, key);
  writeScope.remember('r', realm.id + '\u0000' + key, had
    ? { field: key, present: true,
        value: snapValue(realm.overrides[key]), refused: refused }
    : { field: key, present: false, refused: refused });
}

// Before update() replaces anything. Only a field this call will change,
// and only while a request owns the write.
function rememberRealmUpdate(realm, spec) {
  if (!writeScope.active() || !realm || !spec) {
    return;
  }
  if (spec.overrides !== undefined) {
    const next = spec.overrides || {};
    const prev = realm.overrides || {};
    const seen = {};
    Object.keys(prev).forEach(function (key) {
      seen[key] = true;
    });
    Object.keys(next).forEach(function (key) {
      seen[key] = true;
    });
    Object.keys(seen).forEach(function (key) {
      if (JSON.stringify(prev[key]) !== JSON.stringify(next[key])) {
        rememberRealmField(realm, key);
      }
    });
  }
  if (spec.name !== undefined) {
    const nextName = String(spec.name).trim() || realm.id;
    if (String(realm.name) !== String(nextName)) {
      rememberRealmField(realm, 'name');
    }
  }
  if (spec.description !== undefined) {
    const nextDesc = String(spec.description).trim();
    if (String(realm.description) !== String(nextDesc)) {
      rememberRealmField(realm, 'description');
    }
  }
  if (spec.replicated && Number(spec.retiringSince) > 0 &&
      !(Number(realm.retiringSince) > 0)) {
    rememberRealmField(realm, 'retiring');
  }
}


/**
 * The name `create()` gives the compensation that removes a realm it
 * created, so an operation that would remove it by hand can ask its unit
 * to (`writeScope.undoOperation()`, #1590 P8).
 * @param id - the realm's id
 * @returns the compensation's tag
 */
function createdTag(id) {
  log.debug("Entering createdTag().");
  log.debug("Leaving createdTag().");
  return 'realm-created\u0000' + String(id);
}
/**
 * Puts one realm field back to the value a failed operation replaced.
 * Does not journal: the caller decides whether the restored value is
 * still owed to the store.
 * @param realmId - the realm
 * @param field - `name`, `description`, `retiring`, or an override key
 * @param image - what `remember()` kept
 */
function restorePersistedField(realmId, field, image) {
  log.debug("Entering restorePersistedField().");
  const realm = realms.get(String(realmId || ''));
  if (!realm || !image) {
    log.debug("Leaving restorePersistedField(). Nothing to restore.");
    return;
  }
  const which = image.field || field;
  if (which === 'name') {
    realm.name = image.value;
  } else if (which === 'description') {
    realm.description = image.value;
  } else if (which === 'retiring') {
    realm.retiringSince = image.value;
  } else {
    if (image.present) {
      realm.overrides[which] = image.value;
    } else {
      delete realm.overrides[which];
    }
    config.markRefusedStored(realm.id, which, !!image.refused);
  }
  // Nothing is announced for an undo, so a reader of generation() is told
  // here.
  rowGeneration += 1;
  log.debug("Leaving restorePersistedField().");
}

function create(given) {
  log.debug("Entering create(). id=" + (given || {}).id);
  const limited = !(given && (given.restored || given.replicated)) &&
    require('./protected_fields').limitRefusal({
      write: 'setting',
      settings: Object.keys((given || {}).overrides || {}) });
  if (limited) {
    log.debug("Leaving create(). It limits agents.");
    return limited;
  }
  // Read back or replicated: a stored value no longer valid is skipped,
  // not the realm (restorableOverrides()).
  const spec = given && (given.restored || given.replicated) &&
    given.overrides
    ? Object.assign({}, given, {
      overrides: restorableOverrides(String(given.id || ''), given.overrides)
    })
    : given;
  const id = String((spec || {}).id || '').trim().toLowerCase();
  const errors = validateId(id);
  if (errors.length) {
    log.debug("Leaving create(). Refused: " + errors.join(' '));
    return errorCodes.mark({ ok: false, errors: errors },
                           errorCodes.codeOf(errors));
  }
  // The domain: the caller's, or `<id>.<the default realm's>`, which is the
  // tree every realm had before domains existed. See the domain's note above.
  const asked = normalizeDomain((spec || {}).domain);
  const domain = asked || normalizeDomain(id + '.' + DEFAULT_REALM.domain);
  const domainErrors = validateDomain(domain, id);
  if (domainErrors.length) {
    log.debug("Leaving create(). Refused for its domain.");
    return errorCodes.mark({ ok: false, errors: domainErrors },
                           errorCodes.codeOf(domainErrors));
  }
  const textErrors = realmTextErrors(spec);
  if (textErrors.length) {
    log.debug("Leaving create(). Refused for its text.");
    return errorCodes.mark({ ok: false, errors: textErrors },
                           errorCodes.codeOf(textErrors));
  }
  // A REALM READ BACK OR REPLICATED IS NOT RE-JUDGED AS A WHOLE (run #300):
  // restorableOverrides() above has checked each value for what it is, and
  // the rules between settings were the writing door's to ask. Asked again
  // here, a pair that door took one at a time — a chosen algorithm, then a
  // list without it — refused the REALM, so a replica or a restart lost it.
  const overrideErrors = given && (given.restored || given.replicated)
    ? [] : checkOverrides((spec || {}).overrides);
  if (overrideErrors.length) {
    log.debug("Leaving create(). Refused for its overrides.");
    return errorCodes.mark({ ok: false, errors: overrideErrors },
                           errorCodes.codeOf(overrideErrors));
  }
  // Not for a realm the store or another process hands back — see
  // kerberosOverrideProblem() for why a restore is never refused for this.
  if (!(spec && spec.restored)) {
    const modeErrors = modeWriteProblems({ id: id, overrides: {} },
                                         (spec || {}).overrides);
    if (modeErrors.length) {
      log.debug("Leaving create(). Refused by the realm's mode.");
      return errorCodes.mark({ ok: false, errors: modeErrors },
                             errorCodes.codeOf(modeErrors) || 'STS-CORE-0103');
    }
    const kerberos = refusedForKerberos(id, Object.assign(
      seededNames(id, domain), (spec || {}).overrides || {}), {});
    if (kerberos) {
      log.debug("Leaving create(). Refused for its Kerberos settings.");
      return kerberos;
    }
    const counted = refusedForCount();
    if (counted) {
      log.debug("Leaving create(). Refused for the realm count.");
      return counted;
    }
  }
  const realm = {
    id: id,
    name: String((spec || {}).name || id).trim() || id,
    description: String((spec || {}).description || '').trim(),
    domain: domain,
    builtin: false,
    createdAt: Date.now(),
    // The seeded names first, so that anything the caller asked for wins over
    // them. A management API call that names its own entityID means it.
    overrides: Object.assign(seededNames(id, domain),
                             (spec || {}).overrides || {})
  };
  // AN ID REMOVED BEFORE IS PURGED AGAIN FIRST (ASVS 5.0.0 2.3.3): remove()
  // carries on past a store that refused to purge, so the new realm must not
  // inherit what that store kept for the old one. Each purge empties one
  // partition and is safe to run twice.
  // A realm another process defined (`replicated`) purges this process's
  // partitions only, for remove()'s reason: the rows in the store under
  // this id are the new realm's.
  if (retired.has(id)) {
    const purgeInfo = { replicated: !!(spec && spec.replicated) };
    purges.forEach(function (purge) {
      try {
        purge(id, purgeInfo);
      } catch (e) {
        log.warn(errorCodes.tag('STS-CORE-0020') +
                 'realms: a store refused to purge "' + id + '" before it ' +
                 'was defined again: ' + ((e && e.message) || e));
      }
    });
  }
  realms.set(id, realm);
  // A realm removed and defined again takes rows again. See acceptsRows().
  retired.delete(id);
  // And a realm that has arrived is no longer one to forget (#1938): the
  // rows that came first are its own.
  unarrived.delete(id);
  log.info('realms: "' + id + '" defined; its endpoints are under ' +
           prefixOf(realm) + '/.');
  // AFTER the row is written, because a builder may want to read the realm
  // back through get() — and because a builder that throws must leave a realm
  // that exists rather than half of one. See onCreate() above.
  built(realm, { restored: !!(spec && spec.restored),
                 replicated: !!(spec && spec.replicated) });
  // And after the builders, so that a watcher writing the registry down does
  // it once the realm is whole. See onChange() above.
  // `restored` rides along for a watcher that must tell a realm somebody
  // CREATED here from one this process only learnt about — `persistence.js`
  // restores a stored or replicated realm through this same function, and
  // `pki.js` builds a certificate branch for the first and not the second.
  changed(realm.id, 'create', {
    restored: !!(spec && spec.restored),
    fields: fieldsHeld(realm)
  });
  // A REALM CREATED BY AN OPERATION THAT IS THEN ROLLED BACK IS REMOVED
  // AGAIN (ASVS 5.0.0 2.3.3, #1590 P3). Its existence has no before-image:
  // what puts it back is `remove()`, with every purge, run once the unit's
  // frames are undone. Not for a realm restored or replicated, which no
  // operation here made, and not for one defined again since.
  if (!(spec && (spec.restored || spec.replicated))) {
    writeScope.compensate(function () {
      log.debug("Entering create()'s compensation. id=" + id);
      if (realms.get(id) === realm) {
        const undone = remove(id);
        log.info('realms: "' + id + '" was removed again: the operation ' +
                 'that defined it was rolled back' +
                 (undone && undone.ok ? '.' : ', and the removal failed.'));
      }
      log.debug("Leaving create()'s compensation.");
    }, createdTag(id));
  }
  log.debug("Leaving create().");
  return { ok: true, errors: [], realm: realm };
}

/**
 * Changes a realm's name, description or whole override object.
 *
 * The domain is fixed at creation and cannot change.
 * @param id - the realm id
 * @param changes - `{ name, description, overrides, domain, replicated,
 *   retiringSince }`; `replicated` marks another process's change
 * @returns `{ ok: true, errors: [], realm }`, or `{ ok: false, errors }` with
 *   an error code
 */
function update(id, changes) {
  log.debug("Entering update(). id=" + id);
  const realm = realms.get(String(id || ''));
  if (!realm) {
    log.debug("Leaving update(). No such realm.");
    return errorCodes.mark({ ok: false,
                             errors: ['No realm called "' + id + '" ' +
        'is defined.'] },
                           'STS-CORE-0013');
  }
  // Replicated: a stored value no longer valid is skipped, not the change
  // (restorableOverrides(), #39).
  const spec = changes && changes.replicated && changes.overrides
    ? Object.assign({}, changes, {
      overrides: restorableOverrides(String(id), changes.overrides) })
    : (changes || {});
  // FIXED AT CREATION — see the domain's note above. The same value again is
  // not a change, which is what lets a replicated update carry the whole row.
  if (spec.domain !== undefined && spec.domain !== null &&
      String(spec.domain) !== '' &&
      normalizeDomain(spec.domain) !== realm.domain) {
    log.debug("Leaving update(). The domain is fixed.");
    return errorCodes.mark({ ok: false,
                             errors: ['The "' + realm.id + '" realm\'s ' +
        'domain is ' + realm.domain + ' and is fixed when the realm is ' +
        'created: it is in every DN in its directory, every SPIFFE ID its ' +
        'authority issued and every key its KDC holds. Remove the realm and ' +
        'create it again under the new domain.'] },
                           'STS-CORE-0101');
  }
  const textErrors = realmTextErrors(spec);
  if (textErrors.length) {
    log.debug("Leaving update(). Refused for its text.");
    return errorCodes.mark({ ok: false, errors: textErrors },
                           errorCodes.codeOf(textErrors));
  }
  if (spec.overrides !== undefined) {
    // The object replaces the realm's, so what it leaves out is changed too.
    const now = spec.overrides || {};
    const limited = !spec.replicated &&
      require('./protected_fields').limitRefusal({ write: 'setting',
        settings: Object.keys(Object.assign({}, realm.overrides, now))
          .filter(function (key) {
            return JSON.stringify(now[key]) !==
              JSON.stringify(realm.overrides[key]);
          }) });
    if (limited) {
      log.debug("Leaving update(). It limits agents.");
      return limited;
    }
    // A REPLICATED UPDATE IS NOT RE-JUDGED AS A WHOLE (2026-11-15, GitHub
    // Actions run #300), for the reason the mode and Kerberos rules below
    // are not asked of it: the process that took the write judged it.
    // restorableOverrides() has checked each value for what it is. The rule
    // between settings that cfa8ca851 made this check apply (#444's D12)
    // judged a pair the writer had taken one setting at a time —
    // `oauth2.accessTokenSigningAlg=ES256`, then `keys.signingAlgorithms=
    // PS256,RS256` — refused it STS-KEYS-0192, and the replica kept its old
    // overrides with nothing said: a client_credentials token signed RS256
    // there, and its stale copy was later written back over the store
    // (sts_signature_policy H, in every mode with request workers).
    const overrideErrors = spec.replicated ? []
      : checkOverrides(spec.overrides);
    if (overrideErrors.length) {
      log.debug("Leaving update(). Refused for its overrides.");
      return errorCodes.mark({ ok: false, errors: overrideErrors },
                             errorCodes.codeOf(overrideErrors));
    }
    // A REPLICATED update is not asked, for a restore's reason: the process
    // that made the change already was, and refusing it here would leave two
    // processes holding different overrides for one realm.
    // The whole object REPLACES the realm's overrides, so the mode is asked
    // of these alone (#171).
    const modeErrors = spec.replicated ? [] :
      modeWriteProblems({ id: realm.id, overrides: {} }, spec.overrides);
    // And an override of pki.pinnedSigners this update takes away (#263).
    const pinnedErrors = spec.replicated ? [] :
      pinnedSignerClearProblems(realm, spec.overrides);
    if (modeErrors.length || pinnedErrors.length) {
      log.debug("Leaving update(). Refused by the realm's mode.");
      return errorCodes.mark({ ok: false,
                               errors: modeErrors.concat(pinnedErrors) },
                             errorCodes.codeOf(modeErrors) ||
                             errorCodes.codeOf(pinnedErrors) ||
                             'STS-CORE-0103');
    }
    const kerberos = spec.replicated ? null :
      refusedForKerberos(realm.id, spec.overrides, realm.overrides);
    if (kerberos) {
      log.debug("Leaving update(). Refused for its Kerberos settings.");
      return kerberos;
    }
  }
  // Taken before any of the writes below, so the change event can name the
  // fields that moved (#1590). An override object is replaced whole, so its
  // previous copy is the one the comparison reads. The same moment keeps
  // the undo image: `beforeFields` below is built AFTER the override object
  // has been replaced, and a rollback has to put back what was there
  // before this call (#2454).
  rememberRealmUpdate(realm, spec);
  const previousOverrides = spec.overrides !== undefined
    ? Object.assign({}, realm.overrides) : null;
  if (spec.overrides !== undefined) {
    realm.overrides = Object.assign({}, spec.overrides);
  }
  const beforeFields = {
    name: realm.name,
    description: realm.description,
    retiringSince: realm.retiringSince,
    overrides: previousOverrides || Object.assign({}, realm.overrides)
  };
  // THE RETIRING MARK (#262) arrives only on a REPLICATED update — another
  // process's `retire()` — and only ever SETS it: see `markRetiring()`.
  if (spec.replicated && Number(spec.retiringSince) > 0 &&
      !(Number(realm.retiringSince) > 0)) {
    if (writeScope.active()) {
      writeScope.remember('r', realm.id + '\u0000retiring',
                          { field: 'retiring', value: realm.retiringSince });
    }
    realm.retiringSince = Number(spec.retiringSince);
    log.info('realms: "' + realm.id + '" is being removed by another ' +
             'process; new sign-ins and issuance in it are refused here too.');
  }
  if (spec.name !== undefined) {
    realm.name = String(spec.name).trim() || realm.id;
  }
  if (spec.description !== undefined) {
    realm.description = String(spec.description).trim();
  }
  log.info('realms: "' + realm.id + '" updated.');
  changed(realm.id, 'update', {
    fields: listChangedFields(beforeFields, realm)
  });
  log.debug("Leaving update().");
  return { ok: true, errors: [], realm: realm };
}

// ---------------------------------------------------------------------------
// THE WRITING END OF THE `realms.*` RULE, AND IT WAS MISSING UNTIL 2026-08-25.
//
// `config.js`'s `realmFor()` answers null for any key starting `realms.`, so a
// realm can never CARRY one of those settings: a realm that could switch realms
// off, or move the prefix it was found under, would be doing it half way
// through the request that found it. The comment above that function calls
// itself "the second of two locks on one door" and says the writing end refuses
// as well — **and the writing end did not**. `POST /admin-api/realms/set` with
// `realms.pathSegment` answered `ok: true` and stored it on the realm, where
// nothing would ever read it. The value was inert, so nothing MISBEHAVED; what
// was wrong is worse than inert, because `GET /admin-api/realms` then listed
// that key among the realm's settings — the API asserting that a realm carries
// a prefix setting no reader will ever consult.
//
// So this is that lock, and every writing path into a realm's overrides goes
// through it: `setOverride()` below and `checkOverrides()` — which is what
// `create()` and `update()` validate a whole object with. One predicate rather
// than three copies, for the reason `gateStateFor()` exists: the two that were
// written separately disagreed within the hour.
//
// It matches by PREFIX rather than naming the settings, so a new `realms.*`
// setting is refused the day it is added rather than the day somebody
// remembers this function. `realms.maxCount` (#368) is covered here like the
// others — it cannot be set ON a realm — and config.js refuses a process-wide
// write of it unless the default realm is ambient, which this function never
// sees: realmFor() answers null and the write does not come through here.
//
// THE SECOND REFUSAL IS `perProcess`, AND IT IS A DIFFERENT RULE. A setting
// carrying that flag is a property of the OS PROCESS rather than of the
// service's behaviour — `workers.requestCount`, the size of the request pool,
// is one — so one realm's value would
// silently be every realm's. The predicate is config.js's own
// `isPerProcess()` and not a copy of it, for the reason this whole function
// exists: the reading end and the writing end of one rule, written separately,
// disagreed within the hour.
function checkRealmOverride(key, raw, stored) {
  log.debug("Entering checkRealmOverride().");
  if (String(key || '').indexOf('realms.') === 0) {
    log.debug("Leaving checkRealmOverride().");
    return '"' + key + '" cannot be set on one realm: it is what decides ' +
      'whether realms exist and where they are found, so a realm carrying it ' +
      'would be changing how it was reached half way through the request ' +
      'that reached it. Set it on the service as a whole — /admin/oauth2, or ' +
      'POST /admin-api/config/set.';
  }
  if (config.isPerProcess(key)) {
    log.debug("Leaving checkRealmOverride().");
    return '"' + key + '" cannot be set on one realm: it is a property of ' +
      'this OS PROCESS rather than of how a realm behaves, so a realm ' +
      'carrying it would be setting it for every other realm as well. Set it ' +
      'on the service as a whole — /admin/config, or POST ' +
      '/admin-api/config/set.';
  }
  log.debug("Leaving checkRealmOverride().");
  // `true` is the `forRealm` argument, and it is what admits the settings
  // that are restart-only for the PROCESS and legitimate on a realm — the
  // `realmRuntime` rows: `oauth2.rfc9700` (the first), `oauth2.oauth21`, and
  // the SPIFFE and Kerberos rows a realm's own sockets and principal database
  // are built from. See the `realmRuntime` paragraph at the top of config.js:
  // for `oauth2.rfc9700`, a realm binds no socket, so the reason that flag is
  // restart-only (it derives `global.https`, and a listener's scheme is
  // settled when it is bound) is not a reason a realm cannot carry it.
  // Everything else that is restart-only is still refused here, in the same
  // sentence as before. `stored`: a value read back or replicated, checked
  // without the rules between settings (restorableOverrides()).
  return stored ? config.checkStoredOverride(key, raw, true)
                : config.checkOverride(key, raw, true);
}

// WHICH CONDITION checkRealmOverride() REFUSED FOR, in its order: the two rules
// that are this file's, then config.js's own three through its twin.
function checkRealmOverrideCode(key, raw) {
  log.debug("Entering checkRealmOverrideCode().");
  if (String(key || '').indexOf('realms.') === 0) {
    log.debug("Leaving checkRealmOverrideCode().");
    return 'STS-CORE-0014';
  }
  if (config.isPerProcess(key)) {
    log.debug("Leaving checkRealmOverrideCode().");
    return 'STS-CORE-0015';
  }
  log.debug("Leaving checkRealmOverrideCode().");
  return config.checkOverrideCode(key, raw, true);
}

// One setting, set or cleared on one realm. Separate from update() because the
// console's configuration page edits a section at a time and the management API
// edits a key at a time, and neither wants to send the whole override object
// back to change one row of it.
/**
 * Sets one setting on one realm.
 *
 * Refuses a `realms.*` or per-process setting, one the realm's mode forbids,
 * and a Kerberos change that is not allowed.
 * @param id - the realm id
 * @param key - the setting
 * @param raw - the value
 * @returns `{ ok: true, errors: [], key }`, or `{ ok: false, errors }` with an
 *   error code
 */
function setOverride(id, key, raw) {
  log.debug("Entering setOverride(). id=" + id + ", key=" + key);
  const limited = require('./protected_fields').limitRefusal(
    { write: 'setting', settings: [key] });
  if (limited) {
    log.debug("Leaving setOverride(). It limits agents.");
    return limited;
  }
  const realm = realms.get(String(id || ''));
  if (!realm) {
    log.debug("Leaving setOverride(). No such realm.");
    return errorCodes.mark({ ok: false,
                             errors: ['No realm called "' + id + '" ' +
        'is defined.'] },
                           'STS-CORE-0013');
  }
  // A RULE BETWEEN SETTINGS READS THIS REALM'S COMPANION, not the caller's
  // (2026-11-14, found by #444's D12): the realm's overrides with this value
  // in them are the write batch, so `oauth2.accessTokenSigningAlg=ES256` is
  // judged against the realm's own `keys.signingAlgorithms`, as the realm's
  // `/admin-api/config/set` judges it (STS-KEYS-0192). A setting the realm
  // does not carry is read at the value it inherits. checkOverrides()'s rule.
  //
  // **AND THE OTHER VALUES OF THE WRITE THIS ONE IS PART OF** (2026-11-15,
  // GitHub Actions run #287): a caller that writes several settings of the
  // ambient realm one by one inside `config.withWriteBatch()` — `Branding.
  // saveSettings()`, a realm's `set-many` — had its batch REPLACED by this
  // one for the length of the check, so the first of a pair legal only
  // together (a dark card, then its light text) was judged against the
  // realm's OLD value of the second and refused. The enclosing batch sits
  // between the stored overrides and this value. It is taken only for a
  // write into the ambient realm, which is the realm such a caller writes.
  const ambient = current();
  const enclosing = ambient && ambient.id === realm.id
    ? config.currentWriteBatch()
    : null;
  const batch = Object.assign({}, realm.overrides, enclosing || {},
                              { [key]: raw });
  // IN THE REALM THE WRITE LANDS IN (#1395, round seven): a rule that
  // reads more than the batch — whether this realm can MAIL, for native
  // self-registration (STS-SREG-0033) — read the caller's realm, so a
  // write from one realm into another was judged by the wrong one's mail.
  const checked = run(realm, function () {
    return config.withWriteBatch(batch, function () {
      return { problem: checkRealmOverride(key, raw),
               code: checkRealmOverrideCode(key, raw) };
    });
  });
  const problem = checked.problem;
  if (problem) {
    log.debug("Leaving setOverride(). Refused: " + problem);
    return errorCodes.mark({ ok: false, errors: [problem] }, checked.code);
  }
  // THE MODE RULE, ASKED IN THE REALM THE WRITE LANDS IN (#171): a
  // TLS-verification skip may not be turned on in a product realm. Asked
  // with that realm ambient, because the mode is per realm and the request
  // carrying this write may be in another.
  const modeProblem = modeWriteProblems(realm, { [key]: raw });
  if (modeProblem.length) {
    log.debug("Leaving setOverride(). Refused by the realm's mode.");
    return errorCodes.mark({ ok: false, errors: modeProblem },
                           errorCodes.codeOf(modeProblem) || 'STS-CORE-0103');
  }
  const after = Object.assign({}, realm.overrides);
  after[key] = raw;
  const kerberos = refusedForKerberos(realm.id, after, realm.overrides);
  if (kerberos) {
    log.debug("Leaving setOverride(). Refused for its Kerberos settings.");
    return kerberos;
  }
  rememberRealmField(realm, key);
  realm.overrides[key] = raw;
  config.markRefusedStored(realm.id, key, false);
  log.info('realms: "' + realm.id + '" sets ' + key + '.');
  changed(realm.id, 'set-override', { fields: [key] });
  log.debug("Leaving setOverride().");
  return { ok: true, errors: [], key: key };
}

/**
 * Clears one setting on one realm, so it comes from the service again.
 *
 * @param id - the realm id
 * @param key - the setting
 * @returns `{ ok: true, errors: [], key }`, or `{ ok: false, errors }` with an
 *   error code
 */
function clearOverride(id, key) {
  log.debug("Entering clearOverride(). id=" + id + ", key=" + key);
  const limited = require('./protected_fields').limitRefusal(
    { write: 'setting', settings: [key] });
  if (limited) {
    log.debug("Leaving clearOverride(). It limits agents.");
    return limited;
  }
  const realm = realms.get(String(id || ''));
  if (!realm) {
    log.debug("Leaving clearOverride(). No such realm.");
    return errorCodes.mark({ ok: false,
                             errors: ['No realm called "' + id + '" ' +
        'is defined.'] },
                           'STS-CORE-0013');
  }
  // A stored value this process refused is cleared too (#3127).
  if (!Object.prototype.hasOwnProperty.call(realm.overrides, key) &&
      !config.isRefusedStored(realm.id, key)) {
    log.debug("Leaving clearOverride(). Nothing was set.");
    return errorCodes.mark({ ok: false, errors: ['"' + key + '" is not set ' +
        'on realm "' +
      realm.id + '"; it already comes from what the whole service is ' +
      'configured with.'] }, 'STS-CORE-0016');
  }
  const after = Object.assign({}, realm.overrides);
  delete after[key];
  const pinned = pinnedSignerClearProblems(realm, after);
  if (pinned.length) {
    log.debug("Leaving clearOverride(). A pinned signer is live.");
    return errorCodes.mark({ ok: false, errors: pinned },
                           errorCodes.codeOf(pinned) || 'STS-PKI-0215');
  }
  const kerberos = refusedForKerberos(realm.id, after, realm.overrides);
  if (kerberos) {
    log.debug("Leaving clearOverride(). Refused for its Kerberos settings.");
    return kerberos;
  }
  rememberRealmField(realm, key);
  delete realm.overrides[key];
  config.markRefusedStored(realm.id, key, false);
  log.info('realms: "' + realm.id + '" no longer sets ' + key + '.');
  changed(realm.id, 'clear-override', { fields: [key] });
  log.debug("Leaving clearOverride().");
  return { ok: true, errors: [], key: key };
}

// The mode rule of `config.modeWriteProblem()` for a set of overrides that
// are about to be written to a realm (#171), asked with the realm AS IT WILL
// BE ambient — its overrides and these together — so that a create or an
// update that sets `global.mode=product` and turns a TLS-verification skip on
// in one body is refused like the two writes made one at a time. Not asked
// for a restore or a replicated change: those were asked when they were made,
// and a stored value is ignored where it is read.
function modeWriteProblems(realm, overrides) {
  log.debug("Entering modeWriteProblems().");
  const candidate = Object.assign({}, realm || {}, {
    candidate: true,
    overrides: Object.assign({}, (realm && realm.overrides) || {},
                             overrides || {})
  });
  const errors = [];
  run(candidate, function () {
    Object.keys(overrides || {}).forEach(function (key) {
      const problem = config.modeWriteProblem(key, overrides[key]);
      if (problem) {
        errors.push(problem);
        // The code config.js gives the same refusal — STS-CORE-0103 for the
        // mode, STS-PKI-0215 for a pinned signer (#263), STS-MAIL-0003 for
        // the capture transport — so a realm door and a process door name
        // one refusal alike.
        firstCode(errors, config.modeWriteCode(key, overrides[key]));
      }
    });
  });
  log.debug("Leaving modeWriteProblems(). " + errors.length);
  return errors;
}

// A REALM OVERRIDE OF `pki.pinnedSigners` TAKEN AWAY (#263) — a clear, or an
// update whose overrides no longer carry it — asked what a write of the value
// it falls back to would be asked, with the realm as it will be ambient. See
// config.js's pinnedSignerWriteProblem().
function pinnedSignerClearProblems(realm, after) {
  log.debug("Entering pinnedSignerClearProblems().");
  const key = 'pki.pinnedSigners';
  if (!Object.prototype.hasOwnProperty.call(realm.overrides || {}, key) ||
      Object.prototype.hasOwnProperty.call(after || {}, key)) {
    log.debug("Leaving pinnedSignerClearProblems(). Not taken away.");
    return [];
  }
  const candidate = Object.assign({}, realm, { candidate: true,
    overrides: Object.assign({}, after || {}) });
  const errors = [];
  run(candidate, function () {
    const fallsBackTo = String(config.value(key));
    const problem = config.modeWriteProblem(key, fallsBackTo);
    if (problem) {
      errors.push(problem);
      firstCode(errors, config.modeWriteCode(key, fallsBackTo));
    }
  });
  log.debug("Leaving pinnedSignerClearProblems(). " + errors.length);
  return errors;
}

// Validate a whole override object without applying any of it, which is the
// same all-or-nothing rule config.js's checkOverride() exists for: a realm that
// took three of four settings and refused the fourth would be a realm nobody
// asked for.
//
// **THE OTHER OVERRIDES OF THE SAME WRITE ARE WHAT A RULE BETWEEN SETTINGS
// READS (2026-11-14, found by #444's D12).** A realm's overrides arrive as one
// object, and each key was checked alone, so a rule naming a companion
// setting (STS-KEYS-0192: an algorithm chosen outside the list that governs
// it) read the companion's value in force — the caller's realm's — and not
// the one beside it: `oauth2.accessTokenSigningAlg=ES256` was taken under
// `keys.signingAlgorithms=RS256` in the same object, which the realm's own
// `/admin-api/config/set` refuses. The keys are checked inside
// `config.withWriteBatch()`, which is how `set-many` hands a rule the values
// posted together. A key the object does not carry is the default realm's,
// which is what the realm inherits for it: the object REPLACES the realm's
// overrides.
function checkOverrides(overrides) {
  log.debug("Entering checkOverrides().");
  const errors = [];
  config.withWriteBatch(overrides || {}, function () {
    checkEachOverride(overrides, errors);
  });
  log.debug("Leaving checkOverrides().");
  return errors;
}

function checkEachOverride(overrides, errors) {
  log.debug("Entering checkEachOverride().");
  Object.keys(overrides || {}).forEach(function (key) {
    // checkRealmOverride() and not config.checkOverride(), so that the two
    // `realms.*` settings are refused on a create and an update exactly as they
    // are on a set. This was the door the `create` fix opened: until 2026-08-25
    // `realmsAction()` dropped `overrides` on the floor, so nothing reached
    // here from that direction and the missing refusal could not be provoked.
    const problem = checkRealmOverride(key, overrides[key]);
    if (problem) {
      errors.push(problem);
      firstCode(errors, checkRealmOverrideCode(key, overrides[key]));
    }
  });
  log.debug("Leaving checkEachOverride().");
}

// ---------------------------------------------------------------------------
// A REALM'S KERBEROS, AND THE THREE RULES A KEY-AT-A-TIME CHECK CANNOT MAKE
// (2026-09-15).
//
// Port 88 is one socket for every realm, and the KDC chooses the realm a
// request is for by the Kerberos realm NAME inside it. So three things about a
// realm's
// overrides are wrong together that are each fine alone, and
// checkRealmOverride() — which sees one key and no realm — cannot see any of
// them:
//
//   1. **KERBEROS ON WITH NO NAME OF ITS OWN** (STS-KRB-0123). The realm would
//      inherit the process's `krb5.realm`, and two realms answering to one name
//      is a request the KDC cannot route. rcbj's decision was that the operator
//      names it, so nothing is seeded and turning it on without one is refused.
//   2. **A NAME ANOTHER REALM ALREADY ANSWERS TO** (STS-KRB-0124) — another
//      realm's own `krb5.realm`, the default realm's, or a Kerberos realm the
//      default realm's KDC answers as besides its own (the development
//      partner, PARTNER.COM, since #430 retired `krb5.trustedRealm`; asked of
//      the principal database, LAZILY — it requires this file). Compared
//      without
//      regard to case: Kerberos names are case-sensitive on the wire, and two
//      realms that differ only in case are two realms a person cannot tell
//      apart in a krb5.conf.
//   3. **A RENAME, OR A CLEAR, WHILE IT IS ON** (STS-KRB-0125). Every key in
//      that realm's database is salted with the name, so a rename under a
//      running KDC would leave every person's stored keys naming a realm the
//      KDC no longer answers as. Turn it off, rename, turn it on.
//
// **THEY ARE ASKED IN THE ORDER 3, 1, 2**, which is not the order they are
// written in above: CLEARING the name of a realm whose Kerberos is on satisfies
// rule 1 as well (it is then on with no name), and the sentence somebody needs
// for that change is the one about keys being salted rather than the one about
// turning Kerberos on.
//
// Asked with the overrides a write WOULD leave (`after`) beside the ones it
// found (`before`), by every door that writes a realm's overrides. A realm
// RESTORED from the store is not asked: refusing to restore a realm because the
// process's own `krb5.realm` changed across a restart would lose the realm, and
// the KDC's router reports a collision it finds instead (krb5_principals.js).
// ---------------------------------------------------------------------------
function ownKerberosName(overrides) {
  log.debug("Entering ownKerberosName().");
  const raw = overrides && overrides['krb5.realm'];
  log.debug("Leaving ownKerberosName().");
  return raw === undefined || raw === null ? '' : String(raw).trim();
}

function ownKerberosEnabled(overrides) {
  log.debug("Entering ownKerberosEnabled().");
  if (!overrides ||
      !Object.prototype.hasOwnProperty.call(overrides, 'krb5.enabled')) {
    log.debug("Leaving ownKerberosEnabled(). Not set on the realm.");
    return false;
  }
  const parsed = config.parseAs('krb5.enabled', overrides['krb5.enabled']);
  log.debug("Leaving ownKerberosEnabled().");
  return !!(parsed.ok && parsed.value === true);
}

function kerberosOverrideProblem(id, after, before) {
  log.debug("Entering kerberosOverrideProblem(). id=" + id);
  const name = ownKerberosName(after);
  const enabled = ownKerberosEnabled(after);
  if (ownKerberosEnabled(before) && enabled &&
      name !== ownKerberosName(before)) {
    log.debug("Leaving kerberosOverrideProblem(). Renamed while on.");
    return { code: 'STS-KRB-0125',
             message: 'krb5.realm cannot be changed on realm "' + id + '" ' +
               'while its Kerberos is on: every key in that realm\'s ' +
               'principal database is salted with the name, so the people ' +
               'and services in it would hold keys for a realm the KDC no ' +
               'longer answers as. Turn krb5.enabled off, change the name, ' +
               'and turn it on again.' };
  }
  if (enabled && !name) {
    log.debug("Leaving kerberosOverrideProblem(). On with no name.");
    return { code: 'STS-KRB-0123',
             message: 'Kerberos cannot be turned on for realm "' + id + '" ' +
               'until it has a krb5.realm of its own. Port 88 is shared by ' +
               'every realm and a request is routed by the Kerberos realm ' +
               'name inside it, so a realm that inherited the service\'s ' +
               'name would be a second realm answering to it. Set krb5.realm ' +
               'on ' +
               'this realm first (in the same change is fine).' };
  }
  if (name && name !== ownKerberosName(before)) {
    const wanted = name.toUpperCase();
    const taken = [];
    const processName = String(run(DEFAULT_REALM, function () {
      return config.value('krb5.realm');
    }) || '');
    if (processName.toUpperCase() === wanted) {
      taken.push('the default realm, whose Kerberos realm is ' + processName);
    }
    let alsoServed = [];
    try {
      alsoServed = require('../kerberos/krb5_principals.js')
        .servedIn(DEFAULT_ID).filter(function (one) {
          return String(one).toUpperCase() !== processName.toUpperCase();
        });
    } catch (e) {
      // A process without the KDC answers as no other realm.
      log.debug('Caught in kerberosOverrideProblem(): ' +
                ((e && e.message) || e));
      alsoServed = [];
    }
    alsoServed.forEach(function (one) {
      if (String(one).toUpperCase() === wanted) {
        taken.push(one + ', the second Kerberos realm the default realm ' +
                   'answers as in development mode');
      }
    });
    realms.forEach(function (other) {
      if (other.id !== id &&
          ownKerberosName(other.overrides).toUpperCase() === wanted) {
        taken.push('realm "' + other.id + '"');
      }
    });
    if (taken.length) {
      log.debug("Leaving kerberosOverrideProblem(). Name taken.");
      return { code: 'STS-KRB-0124',
               message: 'krb5.realm "' + name + '" cannot be given to realm "' +
                 id + '": ' + taken.join(' and ') + ' already answers to ' +
                 'that name (compared without regard to case). The KDC on ' +
                 'port 88 routes a request by that name, so two realms ' +
                 'holding it could not both be reached.' };
    }
  }
  log.debug("Leaving kerberosOverrideProblem().");
  return null;
}

// The same, as the `{ ok:false, errors }` answer every door here returns, or
// null when there is nothing to refuse.
// ---------------------------------------------------------------------------
// A REALM'S OWN LISTENERS, ITS MAPPING AND ITS COOKIE DOMAIN (#99 2026-10-02,
// #472 2026-10-07): the rules `listeners.realm`, `listeners.applications` and
// `authn.cookieDomain` must meet together, with every other realm's and the
// process's as they are. `common/listener_map.js` owns them, and is required
// LAZILY: it requires this file, and by the time a realm is written both are
// loaded.
// ---------------------------------------------------------------------------
/**
 * The rules a realm's listener overrides must meet, taken together.
 *
 * @param id - the realm id
 * @param after - the realm's overrides as they would be
 * @returns `{ code, message }`, or null when they are acceptable
 */
function listenerOverrideProblem(id, after) {
  log.debug("Entering listenerOverrideProblem(). id=" + id);
  const found = require('./listener_map').realmOverridesProblem(id, after);
  log.debug("Leaving listenerOverrideProblem().");
  return found;
}

function refusedForKerberos(id, after, before) {
  log.debug("Entering refusedForKerberos().");
  // AND THE LISTENERS' RULES (#99, #472), asked at the same four doors for
  // the same reason: a set of overrides is accepted or refused WHOLE.
  const problem = kerberosOverrideProblem(id, after, before) ||
    listenerOverrideProblem(id, after);
  log.debug("Leaving refusedForKerberos().");
  return problem
    ? errorCodes.mark({ ok: false, errors: [problem.message] }, problem.code)
    : null;
}

// ---------------------------------------------------------------------------
// "A REALM ROW CHANGED", ADDED 2026-08-27 FOR PERSISTENCE, AND IT IS AN EVENT
// RATHER THAN A SLOT.
//
// `onCreate()` and `onRemove()` below already cover two of the five doors into
// this registry. The other three — `update()`, `setOverride()` and
// `clearOverride()` — had no hook at all, because until a realm could be
// written down there was nothing that needed to know a name or an override had
// changed. Now there is.
//
// **IT IS NOT ANOTHER INVERTED HOOK AND THE DISTINCTION IS WORTH KEEPING.**
// Rule 3e's slots exist because a require in the obvious direction would close
// a cycle or move a route, and the module on the far end fills a hole this one
// left. This is the opposite shape: `persistence/persistence.js` REQUIRES this
// file, in the ordinary direction, and subscribes. Nothing here knows what
// persistence is or whether any exists, and a process that never loaded that
// module has an empty listener list and behaves exactly as it did.
//
// It fires AFTER the change, for the reason `built()` runs after the registry
// row is written: a listener that reads the registry back must see what the
// caller just did. A listener that throws is logged and does not fail the
// operation — the realm IS renamed, and a persistence layer that could not
// write it down has not made that less true.
// ---------------------------------------------------------------------------
const watchers = [];

// THE GENERATION OF THE REALM ROWS: one more after every change `changed()`
// announces and after every field a failed operation put back
// (`restorePersistedField()`, which announces nothing). A reader that keeps
// something derived from every realm, such as the token endpoint's map of
// pinned issuers, compares it with the number it kept rather than walking
// the realms on each request. A replicated change arrives through
// `create()`, `update()` or `remove()`, so it moves this as well.
let rowGeneration = 0;

/**
 * Answers the generation of the realm rows: it moves whenever one changes.
 *
 * @returns a number that only grows
 */
// Hot path: read on every identity assertion request. No Entering/Leaving
// pair.
function generation() {
  return rowGeneration;
}

/**
 * Subscribes to every change of a realm row.
 *
 * The listener runs after the change; one that throws is logged and does
 * not fail it.
 * @param fn - called with `(id, what, info)`, `what` being `create`,
 *   `update`, `set-override`, `clear-override`, `retire` or `remove`.
 *   `info.fields` names the fields that moved, each a persistence key
 *   `id + NUL + field` (#1590)
 */
function onChange(fn) {
  log.debug("Entering onChange().");
  watchers.push(fn);
  log.debug("Leaving onChange().");
}

function changed(id, what, info) {
  log.debug("Entering changed(). id=" + id + ", what=" + what);
  rowGeneration += 1;
  watchers.forEach(function (watcher) {
    try {
      watcher(id, what, info || {});
    } catch (e) {
      // Swallowed and named: a watcher that cannot do its job must not undo
      // the caller's, and the caller's job here already succeeded.
      log.warn(errorCodes.tag('STS-CORE-0018') +
               'realms: a change watcher threw for "' + id + '" (' + what +
               '): ' + e.message);
    }
  });
  log.debug("Leaving changed(). " + watchers.length + " watcher(s).");
}

// ---------------------------------------------------------------------------
// REMOVING A REALM MUST TAKE ITS STATE WITH IT.
//
// Everything a realm accumulated — its sessions, its tokens, its authorization
// codes, its statistics, its audit log, its signing key — lives in the stores
// below, partitioned by realm id. If removal only dropped the registry row,
// creating a realm with the same id again would inherit the last one's sessions
// and tokens, which is the single most surprising thing a re-created realm
// could do. So every store registers a purge, and this is what calls them.
// ---------------------------------------------------------------------------
const purges = [];

// The ids removed in this process and not defined again. See acceptsRows().
const retired = new Set();

/**
 * Registers a purge that runs when a realm is removed.
 *
 * @param fn - called with the removed realm's id and `{ replicated }`; a
 *   replicated removal must delete nothing from the store
 */
function onRemove(fn) {
  log.debug("Entering onRemove().");
  purges.push(fn);
  log.debug("Leaving onRemove().");
}

// ---------------------------------------------------------------------------
// AND WHAT A PROCESS HOLDS FOR A REALM IT NEVER DEFINED, WHICH THE STORE NO
// LONGER LISTS, IS FORGOTTEN (2026-11-20, #1938).
//
// `acceptsRows()` admits a row of a realm that has not arrived here — its
// rows may come first — so a realm created and removed on another node
// between two of this process's realm reads leaves rows here in partitions
// no `remove()` will ever purge: this process never defined the realm, so
// it never removes it. Run #569's single-node stack showed it for the
// keystore (#1937 fixed the data keys; #1938 the signing-key set); every
// per-realm store this file declares has the same door, because a
// replicated minted row of that realm is written into its partition by
// `restore()`, and the realm's removal deletes its `sts_minted` rows in one
// statement with no change row per row. The rows stayed for the life of the
// process, and a realm later created under the same id would have arrived
// holding them — the one surprise `remove()`'s purges exist to prevent.
//
// **THE STORE IS THE JUDGE, NOT A TIMER**, as in #1937: `persistence.js`'s
// realm applier hands `forgetUnarrived()` the ids `sts_realms` lists and the
// ids this process held something for BEFORE it read them. An id held
// before the read, not listed by it and still not defined here is a realm
// that was removed before it arrived: a realm's rows reach this process only
// after its `sts_realms` row commits (a realm is answered after its commit,
// and everything minted in it is minted by a request after that), so a
// realm that is merely on its way is listed by any read that began after
// its rows were here.
//
// **A FORGET IS NOT A PURGE.** It touches memory only — a purge also
// deletes store rows, counts removals and tells observers, all of which
// belong to a realm that existed here — and it does not retire the id:
// a realm created under it later takes rows as any new realm does.
// ---------------------------------------------------------------------------
const forgetters = [];

// Ids a partition was built for while no realm of that id was defined here.
// Filled by `keyed()` on the miss, which is the only place a partition is
// made; emptied by `create()` and `remove()` and by a forget.
const unarrived = new Set();

/**
 * Registers an in-memory drop for a realm this process never defined and the
 * store no longer lists (#1938). A forget deletes nothing from the store.
 *
 * @param forget - called with the realm id
 * @param held - optional; answers the ids of realms not defined here that
 *   the registrant holds something for
 */
function onForget(forget, held) {
  log.debug("Entering onForget().");
  forgetters.push({ forget: forget,
                    held: typeof held === 'function' ? held : null });
  log.debug("Leaving onForget().");
}

// Whether `id` names a realm that could be forgotten: not the default realm,
// not an internal scope (a leading `*`, which no realm id can carry), not
// defined here, and not removed here (a removed realm's partitions are the
// purge's, and it has run).
function forgettable(id) {
  log.debug("Entering forgettable().");
  const key = String(id || '');
  log.debug("Leaving forgettable().");
  return key !== '' && key !== DEFAULT_ID && key !== 'default' &&
         key.charAt(0) !== '*' && !realms.has(key) && !retired.has(key);
}

/**
 * The ids of realms not defined here that this process holds something for,
 * in a partition or in a registrant's own maps (#1938). Taken BEFORE the
 * store's realm list is read, so `forgetUnarrived()` judges only what was
 * here before the read began.
 *
 * @returns a Set of realm ids
 */
function heldUnarrivedIds() {
  log.debug("Entering heldUnarrivedIds().");
  const out = new Set();
  unarrived.forEach(function (id) {
    if (forgettable(id)) {
      out.add(id);
    }
  });
  forgetters.forEach(function (one) {
    if (!one.held) {
      return;
    }
    try {
      Array.from(one.held() || []).forEach(function (id) {
        if (forgettable(id)) {
          out.add(String(id));
        }
      });
    } catch (e) {
      // Not fatal: what that registrant holds is judged at the next read.
      log.debug("Caught in heldUnarrivedIds(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving heldUnarrivedIds(). " + out.size);
  return out;
}

/**
 * Forgets what this process holds for each id of `heldBefore` the store's
 * realm list `listedIds` does not name and no realm here defines (#1938).
 * Memory only: nothing is deleted from the store, and the id is not retired.
 *
 * @param listedIds - the ids `sts_realms` lists (a Set or an array)
 * @param heldBefore - `heldUnarrivedIds()`, taken before that list was read
 * @returns the ids forgotten
 */
function forgetUnarrived(listedIds, heldBefore) {
  log.debug("Entering forgetUnarrived().");
  const listed = new Set(Array.from(listedIds || []).map(String));
  const gone = Array.from(heldBefore || []).map(String).filter(function (id) {
    return forgettable(id) && !listed.has(id);
  });
  gone.forEach(function (id) {
    let refused = false;
    forgetters.forEach(function (one) {
      try {
        one.forget(id);
      } catch (e) {
        refused = true;
        log.warn(errorCodes.tag('STS-CORE-0180') + 'realms: a store ' +
                 'refused to forget what it holds for "' + id + '", a ' +
                 'realm this process never defined and the store no longer ' +
                 'lists: ' + ((e && e.message) || e) + '. It is asked ' +
                 'again at the next realm read.');
      }
    });
    if (!refused) {
      unarrived.delete(id);
    }
  });
  if (gone.length) {
    log.info('realms: ' + gone.length + ' realm(s) this process never ' +
             'defined are not in the store, so they were removed before ' +
             'they arrived here; what this process held for them was ' +
             'forgotten (' + gone.join(', ') + ').');
  }
  log.debug("Leaving forgetUnarrived(). " + gone.length);
  return gone;
}

// ---------------------------------------------------------------------------
// AND THE OTHER END: A REALM THAT NEEDS SOMETHING BUILT MUST GET IT BUILT.
//
// `keyed()` covers every store that can be built LAZILY — a Map made on first
// touch, a signing key generated the first time something is signed — and that
// is almost all of them, which is why this hook did not exist until the
// embedded directory needed one.
//
// The directory is the case `keyed()` cannot answer, and it is worth being
// precise about why, because it IS a `map()` now. Each realm has a store of its
// own — `map()` would have made one lazily — but it is served by a SOCKET that
// has no realm on it: an `ldapsearch` arrives on 389 asking for a base DN, and
// "first touch" for a directory can be a client asking for a subtree that has
// never been written. A lazily-built store would answer that with an empty
// directory rather than the seeded one every other realm has, and an empty
// directory and LDAP_NO_SUCH_OBJECT are both wrong answers to "show me acme".
// So the realm's directory has to be BUILT from the moment the realm exists,
// which means a hook that fires on CREATE.
//
// A listener that throws does not stop the realm being created — the registry
// row is already written by then, exactly as `onRemove()`'s purges run after
// the row is deleted. The asymmetry is deliberate in both directions: a realm
// that exists with an unbuilt subtree is recoverable (build it), and a create
// that failed half way is not.
// ---------------------------------------------------------------------------
const builders = [];

/**
 * Registers a builder that runs when a realm is created.
 *
 * @param fn - called with `(id, realm, origin)`; `origin` is
 *   `{ restored, replicated }` — `restored` for a realm read back from the
 *   store or learnt from another process, `replicated` for the second kind
 *   only, whose rows are on their way (`ldap_server.js`'s builder)
 */
function onCreate(fn) {
  log.debug("Entering onCreate().");
  builders.push(fn);
  log.debug("Leaving onCreate().");
}

function built(realm, origin) {
  log.debug("Entering built(). id=" + realm.id);
  builders.forEach(function (build) {
    try {
      build(realm.id, realm, origin || {});
    } catch (e) {
      log.warn(errorCodes.tag('STS-CORE-0019') +
               'realms: a store could not build itself for "' + realm.id +
               '": ' + e.message);
    }
  });
  log.debug("Leaving built(). " + builders.length + " store(s) built.");
}

// ---------------------------------------------------------------------------
// BEFORE A REALM GOES, ITS PEOPLE AND ITS RECEIVERS ARE TOLD (#232,
// 2026-09-26).
//
// `remove()` below drops the registry row and runs every store's purge — the
// directory, the sessions, the SSF streams and their delivery queues — and
// said nothing to anybody while doing it: no RISC `account-purged` for the
// people in the realm, no CAEP `session-revoked` and no back-channel Logout
// Token for a live session, and no `stream-updated` to a receiver whose stream
// vanished. The purges cannot do it: they run in registration order, the
// directory's goes early, and a purge that sent an event would be sending it
// into a delivery queue the next purge empties.
//
// So `retire()` is the administrator's door, and it runs two phases of hooks
// BEFORE `remove()`, each in the realm being removed:
//
//   1. **announce** (synchronous, in registration order): every session ended
//      through the ordinary path (`authn`, `initiating_entity: admin`), and
//      `account-purged` for every person (`ldap_server`, which hands each to
//      the account observers without ending anything a second time);
//   2. **deliver** (asynchronous, in registration order, BOUNDED): the
//      session ends' cluster claims and the realm's outbound deliveries
//      settle (`authn`), and the SSF queues drain, every stream is told
//      `stream-updated` `disabled`, and what was never delivered is counted
//      (`ssf`).
//
// **THE BOUND IS `realms.removalDeliveryTimeoutS`** (10 s), read in the realm
// the removal is made FROM. A receiver that never answers cannot hold a
// removal for ever; what did not settle inside it is logged with
// `STS-CORE-0120`, naming each hook, and the realm goes anyway. 0 announces
// and does not wait at all.
//
// **ONLY THE NODE THAT RECEIVED THE ACT RETIRES.** A removal replicated from
// another node (`persistence.js`) calls `remove()` alone: the sessions are a
// shared store, so ending them there ended them for the cluster, and the SETs
// were sent once, by the node that did it. Tests and restore paths call
// `remove()` too, and are unchanged.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A REALM BEING RETIRED TAKES NOTHING NEW (#262, 2026-09-26).
//
// `retire()` below ends every session and announces the realm's going, then
// waits — up to `realms.removalDeliveryTimeoutS` — for that to be delivered.
// Until #262 a sign-in made in that window SUCCEEDED: it started a session
// the announce phase had already walked past, and the purge then dropped it
// with no `session-revoked` and no Logout Token, which is exactly the silent
// ending #232 exists to prevent. The same held for a token, an assertion or a
// certificate issued in the window.
//
// So the FIRST thing `retire()` does is mark the realm RETIRING, and while it
// is, nothing new is started or issued in it, in both modes:
//
//   * `common/issuance_gate.js`'s `check()` refuses FIRST, before the disabled
//     account and before any shortcut — every issuance site asks it: a
//     session, every token grant, an authorization code, a SAML or
//     WS-Federation assertion, a WS-Trust token, a Kerberos ticket, a GNAP
//     grant;
//   * `authn`'s `startSession()` refuses first as well, because the sign-in
//     screen asks the gate ahead of time and then passes `gated: true`;
//   * the three issuers that do not ask the gate ask `retiringRefusal()`
//     directly: `common/cert_enrollment.ts` (ACME, EST, SCEP), OpenID4VCI's
//     credential endpoint and the SPIFFE authority's two mints.
//
// Every refusal is `STS-CORE-0121`. What is NOT refused is everything that
// is not new: a sign-out, a revocation, introspection, UserInfo, metadata, a
// JWKS, and above all SSF's poll endpoint, which a poll receiver must be able
// to reach during the wait to collect the events the retirement queued.
//
// **THE MARK IS ON THE REALM ROW (`retiringSince`, an epoch millisecond)**,
// because the realm row is what every process already shares in both modes —
// `persistence.js` writes it to the store and the change log carries it to
// every other process and node, which apply it through `update()` with
// `replicated`. A minted store would not do: development mode persists
// nothing minted. `retire()` then waits (inside the same bound) for the
// `mark` hooks — `persistence.js`'s is a flush — so the row is written before
// the first session is ended, and LISTEN/NOTIFY makes the others prompt.
//
// **IT IS ONE-WAY.** Nothing clears it but the removal itself (the row goes)
// or creating the id again (a new row). A process that dies half way through
// a retirement leaves the realm retiring — refusing sign-ins — until an
// administrator removes it again, which is the act they had already asked for.
//
// **AN INTERRUPTED REMOVAL IS SHOWN, AND FINISHED BY THE SAME ACT (#294).**
// `retiringState()` says when the mark was set and whether the removal is
// still IN PROGRESS or was INTERRUPTED, and `/admin/realms`, the realm's own
// console pages, the sign-in screen's refusal and `GET /admin-api/realms`
// all draw it. The two are told apart by TIME, which every node can read
// alike: a `retire()` finishes within `realms.removalDeliveryTimeoutS` of its
// mark (every phase that waits is bounded by the one deadline, and the
// announce phase is synchronous), so a mark older than that bound plus
// `RETIRING_GRACE_MS` belongs to a removal nobody is running any more — on
// this node or another. A removal running in THIS process is known exactly
// (`retiringHere`) whatever the clock says.
//
// **NO SEPARATE "RESUME" ACTION**, decided on #294: finishing is removing
// again. `retire()` on an interrupted realm keeps the first mark, ends what
// is still live (the sessions the dead process ended are gone and are not
// announced twice), reports the realm's people purged, waits and removes.
// What cannot be known is which people the dead process had already
// reported, so a receiver may be told `account-purged` twice about somebody
// — at least once is the choice, because a person never reported is the
// silent removal #232 exists to prevent. A second `retire()` while one is
// still IN PROGRESS is refused (`STS-CORE-0122`): a double-click, or two
// administrators on two nodes, would otherwise announce everything twice.
// ---------------------------------------------------------------------------

// The margin, past `realms.removalDeliveryTimeoutS`, after which a mark is
// taken to belong to a removal that is no longer running: the final
// `remove()` and its purges, and two nodes' clocks.
const RETIRING_GRACE_MS = CommonProperties.RETIRING_GRACE_MS;

// The realms whose `retire()` is running in THIS process.
const retiringHere = new Set();

// The removal bound, in milliseconds, as `retire()` reads it.
function removalBoundMs() {
  log.debug("Entering removalBoundMs().");
  const boundS = Number(config.value('realms.removalDeliveryTimeoutS'));
  log.debug("Leaving removalBoundMs().");
  return Math.max(0, Number.isFinite(boundS) ? boundS : 10) * 1000;
}

// Null, or what a console page and the API say about a realm being removed:
// `{ since, sinceIso, inProgress, interrupted, finishesBy, refusing, why,
// finish }`. `realmOrId` defaults to the ambient realm.
/**
 * Describes a realm being removed, for a console page and the API.
 *
 * @param realmOrId - a realm record or id; the ambient realm when omitted
 * @returns null when it is not being removed, else `{ since, sinceIso,
 *   inProgress, interrupted, finishesBy, refusing, why, finish }`
 */
// THE WORDS OF A RETIRING REALM'S REFUSAL, once (#2006): the catalog
// sentence, `retiringState()`'s `why` being its English. `sentence` is
// required here and not at load: `helpers.js` requires this file, and
// `sentence` requires `helpers.js`.
function retiringSentence(id, state) {
  log.debug("Entering retiringSentence().");
  const Sentence = require('./sentence');
  const out = !state
    ? Sentence.say('refusals.account.realmRetiring', { realm: id })
    : (state.inProgress
      ? Sentence.say('refusals.account.realmRetiringSince',
                     { realm: id, since: state.sinceIso })
      : Sentence.say('refusals.account.realmRetiringInterrupted',
                     { realm: id, since: state.sinceIso }));
  log.debug("Leaving retiringSentence().");
  return out;
}

function retiringState(realmOrId) {
  log.debug("Entering retiringState().");
  const id = realmOrId === undefined || realmOrId === null
    ? currentId()
    : (typeof realmOrId === 'object' ? String(realmOrId.id || '')
                                     : String(realmOrId));
  const realm = realms.get(id);
  const since = Number(realm && realm.retiringSince) || 0;
  if (!(since > 0)) {
    log.debug("Leaving retiringState(). Not retiring.");
    return null;
  }
  const finishesBy = since + removalBoundMs() + RETIRING_GRACE_MS;
  const inProgress = retiringHere.has(id) || Date.now() < finishesBy;
  const sinceIso = new Date(since).toISOString();
  log.debug("Leaving retiringState(). " +
            (inProgress ? "In progress." : "Interrupted."));
  return {
    since: since,
    sinceIso: sinceIso,
    inProgress: inProgress,
    interrupted: !inProgress,
    finishesBy: finishesBy,
    refusing: 'every new sign-in and every new token, assertion, ticket, ' +
              'credential, certificate and SVID in this realm ' +
              '(STS-CORE-0121); sign-out, revocation, introspection, ' +
              'UserInfo, metadata and the SSF poll endpoint still answer',
    // One copy of the words (#2006): the catalog sentence's English.
    why: String(retiringSentence(id, { inProgress: inProgress,
                                       sinceIso: sinceIso })),
    finish: inProgress
      ? 'Wait: the removal finishes by itself by ' +
        new Date(finishesBy).toISOString() + '.'
      : 'Remove the realm again — the Remove button on its page under ' +
        '/admin/realms, or POST /admin-api/realms/remove with {"id": "' +
        id + '"}, from another realm. That ends what is still live in it, ' +
        'reports its people purged, and removes it.'
  };
}


// Whether `realmOrId` (default: the ambient realm) is being retired. Read from
// the REGISTRY rather than from the ambient object, so a request that entered
// the realm before the mark still sees it.
/**
 * Tells whether a realm is being removed, read from the registry.
 *
 * @param realmOrId - a realm record or id; the ambient realm when omitted
 * @returns true when it is being removed
 */
function isRetiring(realmOrId) {
  log.debug("Entering isRetiring().");
  const id = realmOrId === undefined || realmOrId === null
    ? currentId()
    : (typeof realmOrId === 'object' ? String(realmOrId.id || '')
                                     : String(realmOrId));
  const realm = realms.get(id);
  const answer = !!(realm && Number(realm.retiringSince) > 0);
  log.debug("Leaving isRetiring(). " + answer);
  return answer;
}

// Null, or the refusal an issuer sends when the realm (default: the ambient
// realm) is being retired: `{ realm, since, why }`, marked `STS-CORE-0121`.
/**
 * Returns the refusal an issuer sends while a realm is being removed.
 *
 * @param realmOrId - a realm record or id; the ambient realm when omitted
 * @returns null, or `{ realm, since, interrupted, why }` marked
 *   `STS-CORE-0121`
 */
function retiringRefusal(realmOrId) {
  log.debug("Entering retiringRefusal().");
  if (!isRetiring(realmOrId)) {
    log.debug("Leaving retiringRefusal(). Not retiring.");
    return null;
  }
  const id = realmOrId === undefined || realmOrId === null
    ? currentId()
    : (typeof realmOrId === 'object' ? String(realmOrId.id || '')
                                     : String(realmOrId));
  const state = retiringState(id);
  // A CATALOG SENTENCE (#2006), so a sign-in page draws it in its
  // language: `retiringSentence()`, `retiringState()`'s words too.
  const why = retiringSentence(id, state);
  log.debug("Leaving retiringRefusal(). Refused.");
  // `why` IS THE ENGLISH, as it always was: three issuers hand it to a
  // protocol's own error answer; `said` is the sentence the sign-in screen
  // draws in the page's language (#2006, `issuance_gate.js`'s `asText()`).
  return errorCodes.mark({
    realm: id,
    since: state ? state.since : 0,
    interrupted: !!(state && state.interrupted),
    why: String(why),
    said: why
  }, 'STS-CORE-0121');
}

// Mark `realm` retiring, here and — through the change event — everywhere.
// Idempotent: a second retirement keeps the first mark.
function markRetiring(realm) {
  log.debug("Entering markRetiring(). id=" + realm.id);
  if (Number(realm.retiringSince) > 0) {
    log.debug("Leaving markRetiring(). Already retiring.");
    return;
  }
  realm.retiringSince = Date.now();
  log.info(errorCodes.tag('STS-CORE-0121') + 'realms: "' + realm.id +
           '" is being removed; new sign-ins and issuance in it are ' +
           'refused from now on.');
  changed(realm.id, 'retire', { fields: ['retiring'] });
  log.debug("Leaving markRetiring().");
}

const retirers = [];

// `hook`: `{ name, mark?(id, ctx), announce?(id, ctx), deliver?(id, ctx) }`.
// `mark` is awaited (bounded) after the realm is marked retiring and before
// anything is announced — `persistence.js` writes the mark down there. `ctx`
// carries
// `deadline` (an epoch millisecond), `via` and `initiatingEntity`, and
// `undelivered`, an array a hook pushes `{ what, count }` onto.
/**
 * Registers a hook that runs while a realm is being retired.
 *
 * @param hook - `{ name, mark, announce, deliver }`, each phase optional and
 *   called with `(id, ctx)`; `ctx` carries `deadline`, `via`,
 *   `initiatingEntity` and `undelivered`
 */
function onRetire(hook) {
  log.debug("Entering onRetire().");
  if (hook && typeof hook === 'object' && hook.name) {
    retirers.push(hook);
  }
  log.debug("Leaving onRetire(). " + retirers.length + " hook(s).");
}

// A promise that settles after `ms`, or at once for 0 or less.
function waitMs(ms) {
  log.debug("Entering waitMs().");
  log.debug("Leaving waitMs().");
  return new Promise(function (resolve) {
    if (!(ms > 0)) {
      resolve('late');
      return;
    }
    setTimeout(function () {
      resolve('late');
    }, ms);
  });
}

// Tell everybody, wait (bounded) for it to be delivered, then `remove()`.
// Resolves `remove()`'s answer with a `retirement` member saying what was
// announced and what was not delivered; never rejects.
/**
 * Removes a realm after telling everybody: marks it retiring, runs the
 * retire hooks, waits (bounded by `realms.removalDeliveryTimeoutS`) for
 * delivery, then calls `remove()`.
 *
 * A removal already in progress is refused; an interrupted one is finished.
 * Never rejects.
 * @param id - the realm id
 * @param options - optional; `via` and `initiatingEntity` describe who asked
 * @returns `remove()`'s answer with a `retirement` member, or a refusal
 */
async function retire(id, options) {
  log.debug("Entering retire(). id=" + id);
  const o = options || {};
  const realm = realms.get(String(id || ''));
  if (!realm) {
    log.debug("Leaving retire(). No such realm.");
    return remove(id);
  }
  // A REMOVAL ALREADY RUNNING IS NOT STARTED AGAIN (#294): here, or — by
  // the time its bound allows — on another node. An INTERRUPTED one is
  // finished by carrying on below; see retiringState().
  const already = retiringState(realm);
  if (already && already.inProgress) {
    log.info(errorCodes.tag('STS-CORE-0122') + 'realms: a second removal ' +
             'of "' + realm.id + '" was refused: the one begun at ' +
             already.sinceIso + ' is still in progress.');
    log.debug("Leaving retire(). Already in progress.");
    return errorCodes.mark({ ok: false, retiring: already,
      errors: ['The trust realm "' + realm.id + '" is already being ' +
               'removed (since ' + already.sinceIso + '). ' +
               already.finish] }, 'STS-CORE-0122');
  }
  if (already) {
    log.warn(errorCodes.tag('STS-CORE-0123') + 'realms: finishing the ' +
             'removal of "' + realm.id + '", which was begun at ' +
             already.sinceIso + ' and interrupted.');
  }
  retiringHere.add(realm.id);
  try {
    const finished = await retireMarked(realm, o);
    log.debug("Leaving retire().");
    return finished;
  } finally {
    retiringHere.delete(realm.id);
  }
}

// The body of `retire()`, once it has decided a removal may run.
async function retireMarked(realm, o) {
  log.debug("Entering retireMarked(). id=" + realm.id);
  const boundMs = removalBoundMs();
  const ctx = {
    realmId: realm.id,
    deadline: Date.now() + boundMs,
    // Read after "The session was ended by" in CAEP's reason_admin (#294).
    via: String(o.via || 'the removal of the trust realm "' + realm.id +
                '"'),
    initiatingEntity: String(o.initiatingEntity || 'admin'),
    undelivered: []
  };
  const failed = [];
  const late = [];
  // FIRST, before anything is announced (#262): from here on no new session
  // or issuance starts in the realm, so nothing is started that the announce
  // phase below would walk past. Then the `mark` hooks, awaited within the
  // bound, so the other processes are told before the sessions are ended.
  markRetiring(realm);
  for (let i = 0; i < retirers.length; i++) {
    const hook = retirers[i];
    if (typeof hook.mark !== 'function') {
      continue;
    }
    try {
      const outcome = await Promise.race([
        Promise.resolve(run(realm, function () {
          return hook.mark(realm.id, ctx);
        })).then(function () {
          return 'done';
        }),
        waitMs(ctx.deadline - Date.now())
      ]);
      if (outcome === 'late') {
        late.push(hook.name + ' (mark)');
      }
    } catch (e) {
      failed.push(hook.name + ' (mark): ' + ((e && e.message) || e));
    }
  }
  run(realm, function () {
    retirers.forEach(function (hook) {
      if (typeof hook.announce !== 'function') {
        return;
      }
      try {
        hook.announce(realm.id, ctx);
      } catch (e) {
        failed.push(hook.name + ' (announce): ' + ((e && e.message) || e));
      }
    });
  });
  for (let i = 0; i < retirers.length; i++) {
    const hook = retirers[i];
    if (typeof hook.deliver !== 'function') {
      continue;
    }
    try {
      const outcome = await Promise.race([
        Promise.resolve(run(realm, function () {
          return hook.deliver(realm.id, ctx);
        })).then(function () {
          return 'done';
        }),
        waitMs(ctx.deadline - Date.now())
      ]);
      if (outcome === 'late') {
        late.push(hook.name);
      }
    } catch (e) {
      failed.push(hook.name + ' (deliver): ' + ((e && e.message) || e));
    }
  }
  const undelivered = ctx.undelivered.filter(function (one) {
    return one && Number(one.count) > 0;
  });
  if (failed.length || late.length || undelivered.length) {
    log.error(errorCodes.tag('STS-CORE-0120') + 'realms: before "' +
              realm.id + '" was removed, not everything it owed was ' +
              'delivered within realms.removalDeliveryTimeoutS (' +
              Math.round(boundMs / 1000) + ' s)' +
              (late.length ? '; still waiting: ' + late.join(', ') : '') +
              (undelivered.length ? '; undelivered: ' +
                undelivered.map(function (one) {
                  return one.count + ' ' + one.what;
                }).join(', ') : '') +
              (failed.length ? '; failed: ' + failed.join('; ') : '') +
              '. The realm is removed anyway, and what was queued for it ' +
              'goes with it.');
  }
  const result = remove(realm.id);
  result.retirement = { late: late, failed: failed,
                        undelivered: undelivered,
                        boundSeconds: Math.round(boundMs / 1000) };
  log.debug("Leaving retireMarked().");
  return result;
}

/**
 * Removes a realm at once and purges every store of it.
 *
 * @param id - the realm id
 * @param options - `{ replicated }`: true when another process removed the
 *   realm (or removed it and defined it again), so the purges forget only
 *   what this process holds and delete nothing from the store
 * @returns `{ ok: true, errors: [], realm }`, or `{ ok: false, errors }` with
 *   an error code
 */
function remove(id, options) {
  log.debug("Entering remove(). id=" + id);
  const limited = !(options && options.replicated) &&
    require('./protected_fields').limitRefusal({ write: 'realm' });
  if (limited) {
    log.debug("Leaving remove(). It limits agents.");
    return limited;
  }
  // A REMOVAL ANOTHER PROCESS MADE IS ITS TO WRITE DOWN (#2403's follow-up).
  // Every purge is handed `{ replicated }`, and the two that delete rows
  // from the store (the keystore's and the used-assertion history's) leave
  // the store alone for one: the node that removed the realm deleted them
  // already, and where the id has been defined again since, the rows under
  // it are the NEW realm's, written by the node that defined it.
  const purgeInfo = { replicated: !!(options && options.replicated) };
  const realm = realms.get(String(id || ''));
  if (!realm) {
    log.debug("Leaving remove(). No such realm.");
    return errorCodes.mark({ ok: false,
                             errors: ['No realm called "' + id + '" ' +
        'is defined.'] },
                           'STS-CORE-0013');
  }
  realms.delete(realm.id);
  config.noteRefusedStored(realm.id, []);
  // Before the purges, so a replicated row arriving while they run is refused
  // rather than rebuilding a partition they just emptied. See acceptsRows().
  retired.add(realm.id);
  unarrived.delete(realm.id);
  purges.forEach(function (purge) {
    try {
      purge(realm.id, purgeInfo);
    } catch (e) {
      // A store that cannot purge itself must not stop the others from
      // purging, and it must not leave the registry row behind either — the
      // row is already gone above. Log it and carry on; the worst outcome is
      // state for an id nobody can reach any more.
      log.warn(errorCodes.tag('STS-CORE-0020') +
               'realms: a store refused to purge "' + realm.id + '": ' +
               e.message);
    }
  });
  log.info('realms: "' + realm.id + '" removed, with everything it held.');
  // AFTER the purges, and that ordering is the whole of what makes a removal
  // persist correctly: a watcher fired before them would walk stores that
  // still held the realm's entries and write them all back down.
  // `createdAt` names WHICH realm of that id went (#137): an id may be used
  // again, and a watcher that records the removal on every node needs
  // something the nodes agree on to make the copies one record.
  changed(realm.id, 'remove', {
    createdAt: realm.createdAt,
    replicated: purgeInfo.replicated,
    fields: fieldsHeld(realm)
  });
  log.debug("Leaving remove(). " + purges.length + " store(s) purged.");
  return { ok: true, errors: [], realm: realm };
}

// ---------------------------------------------------------------------------
// PER-REALM STORES.
//
// `map()`, `arr()` and `obj()` return something that behaves like a `Map`, an
// `Array` and a plain object and holds a SEPARATE one per realm. The point is
// the call sites: converting `const sessions = new Map()` to
// `const sessions = realms.map()` is one line, and the ninety places that do
// `sessions.get(id)` are unchanged and stay correct — they read the realm's
// map, because the realm is ambient.
//
// `keyed(factory)` is the general case for a store that is neither: it calls
// the factory once per realm, lazily, and hands back that realm's value. It is
// what gives each realm its own signing key.
//
// EVERY ONE OF THEM REGISTERS A PURGE, which is why they are here rather than
// three copies of a WeakMap trick in three modules.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A PERSISTED STORE IS DECLARED PERSISTED, AND NOWHERE ELSE (2026-09-06).
//
// This is the rule two paragraphs up, read a second time. `common/CLAUDE.md`
// says a store becomes PER REALM at its declaration; since product mode
// learned to write down what this process MINTS, a store also becomes
// PERSISTENT at its declaration:
//
//     const sessions = realms.map({ persist: 'authn.sessions' });
//
// and every one of the ninety call sites is unchanged again, for the same
// reason: `set`, `delete` and `clear` on the facade below — and the `set` and
// `deleteProperty` traps on the two Proxies — are already the only ways any of
// these stores can be mutated. Naming the store is therefore enough to name
// every write to it, which is what makes this ~40 one-line edits rather than
// ~200 call-site edits.
//
// **WHY A JOURNAL RATHER THAN THE DIFF `persistence.js` USES.** That module
// compares the whole directory against a shadow, because `touchDirectory()`
// was already the one choke point and does not say which entry moved. These
// stores are the opposite case on both counts: each has two to four mutation
// points, so naming the key is POSSIBLE — and the rows are hot enough that a
// full JSON.stringify sweep per flush is not affordable, because in postgres
// mode the flush delay is 0 and a sweep of the audit ring and the token
// register would then run on every request that touched either. So the store
// reports the KEY, and the flush writes exactly that key.
//
// **THE OBSERVER IS AN INVERTED HOOK (rule 3e) AND IT PASSES THE TEST IN THE
// ONE DIRECTION THAT MATTERS.** `persistence/persistence_minted.js` requires
// this module — through `persistence.js`, which requires `config.js`, which
// this module fills a slot on — so a require from here to there closes a
// cycle, and node answers a cycle with a half-initialised module whose exports
// are `undefined`. The symptom would arrive later as "changed is not a
// function" from inside a session write.
//
// **AN UNFILLED SLOT MEANS "PERSIST NOTHING", WHICH IS EVERY DEVELOPMENT-MODE
// PROCESS, EVERY `npm test` AND EVERY MEMORY-MODE RUN.** That is the whole
// compatibility story here, and it is the same shape as the empty issuance
// decider in `common/issuance_gate.js`: the absent thing has the harmless
// answer, so a process that loaded half this service is a smaller service
// rather than a broken one.
// ---------------------------------------------------------------------------
let persistObserver = null;

// THE ON-DEMAND READER (#820): `{ active(handle), read(handle, realmId, key),
// byIndex(handle, realmId, indexKey), journalled(handle, realmId, key) }`,
// installed by `persistence_minted.js` once a driver that can answer is
// open. Absent, or not `active()` for the store — an indexed store is not
// until its index is complete — an `onDemand` store is an ordinary Map read
// back whole: memory mode, development, every test with no store.
let onDemandReader = null;

/**
 * Installs the reader an `onDemand` store asks for a row it does not hold.
 *
 * @param reader - the reader, or null to remove it
 */
function setOnDemandReader(reader) {
  log.debug("Entering setOnDemandReader().");
  onDemandReader = reader && typeof reader.read === 'function' &&
    typeof reader.active === 'function' &&
    typeof reader.journalled === 'function' ? reader : null;
  log.debug("Leaving setOnDemandReader(). " + !!onDemandReader);
}

/**
 * Installs the observer every declared store reports its writes to, so
 * that minted state is written down.
 *
 * @param fn - called with `(handle, realmId, key)`
 * @returns true when installed, false when `fn` is not a function
 */
function setPersistObserver(fn) {
  log.debug("Entering setPersistObserver().");
  if (typeof fn !== 'function') {
    log.error(errorCodes.tag('STS-CORE-0021') +
              'realms: setPersistObserver() was given a ' + typeof fn +
              ' rather than a function. Nothing minted will be written down.');
    log.debug("Leaving setPersistObserver(). Refused.");
    return false;
  }
  persistObserver = fn;
  log.info('realms: minted stores will now report their writes; ' +
           declaredHandles.length + ' store(s) were declared before this ' +
           'was installed and are all reachable, because the observer is ' +
           'consulted per write rather than captured at declaration.');
  log.debug("Leaving setPersistObserver(). Installed.");
  return true;
}

// EVERY HANDLE DECLARED, in declaration order. `persistence_minted.js` reads it
// to know what a restore may write into, and `tests/realm_isolation.js` reads
// it to check that no two stores claim one handle — two stores sharing a name
// would each overwrite the other's rows, and the first symptom would be one
// restart later.
const declaredHandles = [];

// The retention a declaration asked for; see `retain` in declareHandle().
function retainOf(options, handle) {
  log.debug("Entering retainOf().");
  const asked = options.retain === undefined ? 'keep' : options.retain;
  if (asked !== 'keep' && asked !== 'age') {
    log.error(errorCodes.tag('STS-CORE-0098') + 'realms: the handle "' +
              handle + '" declares retain "' + String(asked) + '", which is ' +
              'neither "keep" nor "age". It is KEPT: a retention policy ' +
              'that fails should keep data rather than lose it.');
    log.debug("Leaving retainOf(). Unknown; kept.");
    return 'keep';
  }
  log.debug("Leaving retainOf().");
  return asked;
}

// The reason a declaration gave for its writes surviving an abort, or
// null; see `independent` in declareHandle() (#1590 P2).
function independentOf(options, handle) {
  log.debug("Entering independentOf().");
  if (options.independent === undefined) {
    log.debug("Leaving independentOf(). Undone with its operation.");
    return null;
  }
  const declared = writeScope.declareIndependent('m', handle,
    options.independent);
  log.debug("Leaving independentOf().");
  return declared ? String(options.independent).trim() : null;
}

function declareHandle(options, shape, accessors) {
  log.debug("Entering declareHandle().");
  if (!options || !options.persist) {
    log.debug("Leaving declareHandle().");
    return null;
  }
  const handle = String(options.persist);
  const already = declaredHandles.find(function (row) {
    return row.handle === handle;
  });
  if (already) {
    // NOT thrown. A duplicate handle is a programming error, and throwing here
    // would happen at require time and take the whole service down over a
    // store that is at worst not persisted — which is the trade rule 1's
    // "a require that throws takes the service down where a route cannot"
    // already makes for the listeners.
    log.error(errorCodes.tag('STS-CORE-0022') +
              'realms: the handle "' + handle + '" is declared TWICE (' +
              already.shape + ' and ' + shape + '). The second declaration ' +
              'will not be persisted: two stores under one handle would ' +
              'each overwrite the other\'s rows, and the damage would only ' +
              'be visible one restart later.');
    log.debug("Leaving declareHandle().");
    return null;
  }
  declaredHandles.push({
    handle: handle,
    shape: shape,
    scope: options.scope === 'shared' ? 'shared' : 'realm',
    // -----------------------------------------------------------------------
    // HOW TWO PROCESSES' COPIES OF THIS STORE COMBINE, and it is declared here
    // for the same reason everything else about the store is: at the store,
    // once, where somebody changing it will see it.
    //
    //   'replace'  The default and the right answer for almost everything.
    //              The row is whole-valued, so the later write wins and both
    //              processes converge on it — which is EXACTLY the semantics
    //              a single process already has for two concurrent requests.
    //   'own'      This row is MINE. The store is an ACCUMULATOR — a counter
    //              that is incremented, or a ring that is appended to — so a
    //              later write is not a newer version of an earlier one and
    //              replacing would silently lose the other process's work.
    //              Each process writes only its own row, and the fan-in
    //              happens where the value is REPORTED.
    //
    // The test for 'own' is one question: **is a write to this store an
    // ASSIGNMENT or an INCREMENT?** `sessions.set(id, row)` is an assignment
    // and the last one is the truth. `nums.callTotal++` and `events.push(row)`
    // are increments, and there is no "last one".
    // -----------------------------------------------------------------------
    merge: options.merge === 'own' ? 'own' : 'replace',
    // -----------------------------------------------------------------------
    // `contributionsOnRead: true` (2026-10-21, #820), for a `merge: 'own'`
    // store whose other processes' rows only a console page reads: another
    // process's change is NOTED, not read and opened, and the page asks
    // `persistence_replication.refreshContributions()` for the noted rows,
    // in one batch, before it draws. The audit ring is this: each event
    // rewrote a sealed segment of up to 32 events that every process read,
    // opened and parsed — about 5,000 rows a minute on 8081 under a password
    // load, in each of nine processes — for a page nobody had open. A row
    // rewritten many times between two reads is read once.
    // -----------------------------------------------------------------------
    contributionsOnRead: options.merge === 'own' &&
      options.contributionsOnRead === true,
    // -----------------------------------------------------------------------
    // TWO MORE THINGS A STORE SAYS ABOUT ITS ROWS WHEN SEVERAL NODES WRITE
    // THEM (2026-09-14, #46 section 3), both argued in
    // `persistence/persistence_minted.js`:
    //
    //   `tombstone: true`  A deleted key is ENDED, not merely absent: the
    //              store keeps a tombstone and refuses a later write of the
    //              key, so a node holding an old copy cannot bring back a
    //              session another node signed out. Only for keys that are
    //              random handles and never legitimately written again —
    //              never for a counter or anything keyed by a name.
    //   `mergeRow(mine, theirs)`  The row is edited IN PLACE and two nodes can
    //              each edit it; the flush reads the stored row under a lock
    //              and writes what this returns rather than its own copy.
    //              Must be pure and must converge: merging the answer with
    //              either side again gives the answer.
    // -----------------------------------------------------------------------
    // A function of the key, for a store where only some are never reused.
    tombstone: typeof options.tombstone === 'function'
      ? options.tombstone : options.tombstone === true,
    mergeRow: typeof options.mergeRow === 'function' ? options.mergeRow : null,
    // -----------------------------------------------------------------------
    // `mergeOnApply: true` (2026-11-17, the cells mode's
    // `sts_jar_admin_client`): another process's row is MERGED into the copy
    // this process holds, through `mergeRow`, rather than put over it
    // (`persistence_minted.js`'s `applyLocally()`). A row is read when its
    // change-log page is prepared and applied later, so the row that arrives
    // can be older than a write this process committed meanwhile, or than
    // one it has not flushed yet; replaced whole, that write is gone from
    // here, and a pending one is then flushed as the older row. Only for a
    // store whose merge never keeps an older state over a newer one — a
    // state that only moves forward, removals as tombstones — which is what
    // a request reading the row straight after its own write needs.
    // -----------------------------------------------------------------------
    mergeOnApply: options.mergeOnApply === true &&
      typeof options.mergeRow === 'function',
    // ---------------------------------------------------------------------
    // `observation: true` (2026-09-15, #46): a write to this store is a TALLY
    // of what a request did — a decision counted — and not a thing the
    // request did. It is journalled and flushed like any other row, but it
    // does not by itself make a request one that WROTE, so the cluster
    // barrier does not hold a read for it (`cluster/CLAUDE.md`, rcbj's
    // decision 6). A request that wrote anything else is held, and the tally
    // rides that commit. `persistence_minted.js`'s `note()` keeps the count.
    // ---------------------------------------------------------------------
    observation: options.observation === true,
    // ---------------------------------------------------------------------
    // HOW LONG A ROW IS KEPT IN THE STORE (2026-09-18). Until that day every
    // persisted row older than `persistence.mintedRetention` (seven days) was
    // deleted on the next start of ANY node, whatever it held — so a named
    // authorization server, an ACME account, a status-list entry or a
    // revocation made more than a week ago and not written since was gone
    // from the database the next time a container restarted, and from every
    // other node at its own next restart. Now:
    //
    //   'keep'  The default. A row stays until the store deletes it, which it
    //           does when the thing it holds ends — a session signs out, a
    //           grant is revoked, a record expires under the store's own
    //           rules. Configuration, long-lived records and the
    //           `merge: 'own'` accumulators are all this.
    //   'age'   A row is SHORT-LIVED BY NATURE — a nonce, a code, a pending
    //           flow, an in-flight transaction — and a row older than
    //           `persistence.mintedRetention` is left behind only by a
    //           process that stopped before it swept it. Those are dropped at
    //           the next start. Every lifetime such a row can have is far
    //           shorter than the retention.
    //
    // Unknown words are refused loudly and read as 'keep', because the safe
    // failure of a retention policy is to keep data, not to lose it.
    // ---------------------------------------------------------------------
    retain: retainOf(options, handle),
    // ---------------------------------------------------------------------
    // `independent: '<why>'` (2026-12-14, #1590 P2): what this store holds
    // is SPENT by the operation that writes it — a nonce, a `jti`, a replay
    // cache, a rate-limit count, a revocation — and must stay spent when
    // that operation fails and is rolled back. Every write of it is writer
    // 0's (`persistence/write_scope.js`, *What survives an abort*). The
    // value is the sentence saying what was spent; a bare `true` is
    // refused, so an undo cannot be switched off by analogy.
    // ---------------------------------------------------------------------
    independent: independentOf(options, handle),
    // ---------------------------------------------------------------------
    // WHEN ONE ROW STOPS BEING WORTH ANYTHING (2026-09-28, #333).
    //
    // `expiresAt(value, key)` answers the instant, in epoch milliseconds on
    // this process's clock, after which the record under `key` is dead — a
    // code past its expiry, a nonce past its window, a pending flow past its
    // lifetime — or null for a record that does not expire.
    // `persistence_minted.js` calls it when it writes the row and stores the
    // answer in `sts_minted.expires_at`; a restore then never reads a row
    // whose instant has passed, and the `persistence.minted-expiry-purge`
    // job deletes it from the table. Without it the only bound on what a
    // start reads back was `retain: 'age'`'s seven days of WRITE age — and
    // testidp restored 127,131 rows in 31 s, in every process.
    //
    // **IT MUST BE THE RECORD'S OWN EXPIRY AND NEVER EARLIER**: a row it
    // declares dead is gone from every node's next start. A record whose
    // life is extended on use answers the latest instant it could still be
    // live, which the write that extended it recomputes. Pure and cheap — it
    // runs in the flush, for every row written.
    // ---------------------------------------------------------------------
    expiresAt: typeof options.expiresAt === 'function' ? options.expiresAt
      : null,
    // `indexOf(value)` answers the columns of a side table written in the
    // same transaction as the sealed body (#350). Null when the store has
    // none. An option the handle does not keep is not how that table is
    // wired, which is why this is copied the way `expiresAt` is.
    indexOf: typeof options.indexOf === 'function' ? options.indexOf : null,
    // ---------------------------------------------------------------------
    // `restoreInWorkers: false` (#617, 2026-10-14): a REQUEST WORKER does not
    // read this store's rows back at its start. For a store nothing a worker
    // answers reads whole — its only readers are pinned to the front process
    // (`common/request_pool.js`, NEVER_DISPATCHED), which restores it as
    // every process did. A worker still writes its own rows (merged with the
    // stored row at flush, as always) and still applies what the change log
    // brings from the moment it starts, so it never answers from less than
    // what arrived since then; it only skips the history. `scheduler.runs`
    // is the one store that says so: 42,740 of the 52,234 rows each of
    // 8081's processes read back at every start, and read by nothing but
    // /admin/scheduler and its API.
    // ---------------------------------------------------------------------
    restoreInWorkers: options.restoreInWorkers !== false,
    // ---------------------------------------------------------------------
    // `restoreExpiring: false` (#883, 2026-11-11): a start reads this
    // store's rows whose `expires_at` is NULL and leaves the rest. For a
    // store whose bulk is short-lived history and whose live rows — a
    // leader, a queued or running run — carry no expiry. The expiring rows
    // stay in the table until the expiry purge; they are not decrypted into
    // this process. `scheduler.runs` is the store that says so. A worker
    // that also declares `restoreInWorkers: false` still skips the WHOLE
    // store (`skipHandles`); this only narrows what the front reads.
    // ---------------------------------------------------------------------
    restoreExpiring: options.restoreExpiring !== false,
    // ---------------------------------------------------------------------
    // `onDemand` (#820, 2026-10-21): the store is NOT read back whole at a
    // start. A process holds a bounded set of its rows and reads one it does
    // not hold from `sts_minted` by key when it is asked for (see map()
    // below and `persistence_minted.js`'s on-demand reader). For the stores
    // that grow with every person — refresh and grant tokens, families,
    // account sets — which made every start read millions of rows. With
    // `indexBy`, the index is written to `sts_minted_index` beside each row
    // (`lookupsOf`), since a store not held whole cannot be walked.
    // ---------------------------------------------------------------------
    onDemand: !!options.onDemand,
    lookupsOf: options.onDemand && typeof options.indexBy === 'function'
      ? options.indexBy : null,
    // `sortBy(value)` answers a number a console list of the store's
    // newest rows is ordered by, or null (2026-10-22, #820). Written as
    // one more `sts_minted_index` row beside the row (`sort_at`), so
    // `minted.newest` walks a partial index instead of sorting every row
    // by `written_at`, which has only a BRIN: a btree on `written_at`
    // would make every update of `sts_minted` non-HOT
    // (`persistence/CLAUDE.md`, *The newest rows by an index*).
    // NOT GATED ON `onDemand` (#883): a store the front still holds, minus
    // its expiring rows, has the same need — `/admin/scheduler` asks for a
    // newest window of runs it does not keep. `owesMark` stays an index or
    // an expiry backfill, so a sort alone does not start one.
    sortOf: typeof options.sortBy === 'function' ? options.sortBy : null,
    // A store whose rows written before it declared an `expiresAt` have
    // none (#820 part 2): how long after its write such a row lives, in
    // ms. The store is read back whole until those rows are given one
    // (`persistence_minted.js`'s backfill job), since on demand only the
    // store's expiry purge deletes a dead row.
    expiryFromWrittenMs: options.onDemand &&
      typeof options.onDemand.expiryFromWrittenMs === 'function'
      ? options.onDemand.expiryFromWrittenMs : null,
    // Run by the backfill job in the front process, in each realm, while the
    // store is still held whole and just before its completion mark is
    // written (#820 part 3): for an owner that derives a second store from
    // this one and has to fill it once, from everything, before nothing is
    // held whole again. Synchronous; a throw keeps the store whole.
    beforeLive: options.onDemand &&
      typeof options.onDemand.beforeLive === 'function'
      ? options.onDemand.beforeLive : null,
    // ---------------------------------------------------------------------
    // THE ACCESSORS LIVE ON THE REGISTRY ROW AND NOT ON THE STORE, and that is
    // the whole reason this is a registry at all. Two of the three shapes are
    // Proxies over a real Array and a real Object, and a `persistRead` member
    // hung on one of those would be a property name that shadows a row: an
    // audit event keyed "persistRead", a counter field of that name. Keeping
    // them here means a persisted store's public surface is EXACTLY the
    // surface it had before it was declared — `Array.isArray()`,
    // `Object.keys()` and a spread all answer what they always did.
    // ---------------------------------------------------------------------
    dump: accessors.dump,
    // The partition's own Map, uncopied, where the store has one: for a walk
    // of a store too large to copy (#820's backfill). Read it, never write.
    partition: accessors.partition,
    forgetAbsent: accessors.forgetAbsent,
    // The text an undo reads, of a row edited in place (#1590).
    noteClean: accessors.noteClean,
    residentAdd: accessors.residentAdd,
    residentRemove: accessors.residentRemove,
    residentClear: accessors.residentClear,
    keysResident: !!(options.onDemand && options.onDemand.keysResident),
    read: accessors.read,
    restore: accessors.restore,
    remove: accessors.remove
  });
  log.debug('realms: "' + handle + '" declared as a persistable ' + shape +
            '.');
  log.debug("Leaving declareHandle().");
  return handle;
}

// ---------------------------------------------------------------------------
// THE COMMON SHAPE OF AN `expiresAt` HOOK (#333): the record's own expiry is
// one field of it — or the value itself, when the value is a bare number —
// in milliseconds (`scale` 1) or seconds (`scale` 1000). Anything that is not
// a positive number is "does not expire".
// ---------------------------------------------------------------------------
/**
 * Builds an `expiresAt` hook that reads one field of the record.
 *
 * @param field - the field holding the expiry; null for the value itself
 * @param scale - what one unit of it is in milliseconds (1000 for seconds)
 * @returns the hook, `(value) => epoch milliseconds | null`
 */
function expiryField(field, scale) {
  log.debug("Entering expiryField().");
  const factor = Number(scale) > 0 ? Number(scale) : 1;
  log.debug("Leaving expiryField().");
  // A HOT PATH: it runs for every row a minted flush writes, so no
  // Entering/Leaving pair — one would drown the log.
  return function expiryOfField(value) {
    const raw = field === null || field === undefined ? value
      : (value && typeof value === 'object' ? value[field] : null);
    const n = typeof raw === 'string' && isNaN(Number(raw))
      ? Date.parse(raw) / factor : Number(raw);
    return Number.isFinite(n) && n > 0 ? n * factor : null;
  };
}

// What a store calls when something in it moved. `key` is null for a
// whole-store change, which is what a counter object reports — those are one
// small row and rewriting it is cheaper than working out which field moved.
function noteWrite(handle, key) {
  log.debug("Entering noteWrite().");
  noteWriteIn(handle, currentId(), key);
  log.debug("Leaving noteWrite().");
}

// Hot path: a store write inside a request. No Entering/Leaving pair — one
// would drown the log. A write with no record copies nothing. The image is
// the value BEFORE the mutation, and the first write of the key in the
// record is the one that is kept.
//
// NOT a structured clone. This runs on the request's own turn, and a KDC
// exchange's turn is the front process's event loop (#2454). Walking the
// value would copy every byte of it before the map is even updated. A map
// write replaces the value, so the object the map held is already the
// image. An array and a counter object are copied one level by the caller
// (slice, Object.assign) because the next line mutates that container.
// snapValue does the same for a realm setting: a new array or a new
// object, and the bytes of a nested value stay shared.
function snapValue(value) {
  if (Array.isArray(value)) {
    return value.slice();
  }
  if (value && typeof value === 'object') {
    return Object.assign({}, value);
  }
  return value;
}

// ---------------------------------------------------------------------------
// WHAT A ROW EDITED IN PLACE WAS (ASVS 5.0.0 2.3.3, #1590). The image of a
// write is the object the map holds, uncopied, which is right while a caller
// makes a new object. A caller that edits the held object and then `set()`s
// it has edited the image: a rolled-back step-up kept its `acr`. A store
// whose callers do that says so once, `editedInPlace: true`, and every row it
// holds keeps its text as it was last set, restored or merged. The image is
// read from that text. WHAT IT DOES NOT SEE: an edit made after the last
// `set()` and never set is in the live row and not in the text, so it is lost
// by a rollback.
// ---------------------------------------------------------------------------
const cleanRows = new WeakMap();

// Hot path: every write of such a store. No Entering/Leaving pair.
function noteClean(value) {
  if (!value || typeof value !== 'object') {
    return;
  }
  try {
    cleanRows.set(value, JSON.stringify(value));
  } catch (e) {
    log.debug("Caught in noteClean(): " + ((e && e.message) || e));
    cleanRows.delete(value);
  }
}

// Hot path: every write inside a unit. No Entering/Leaving pair.
function cleanOf(value) {
  const text = value && typeof value === 'object'
    ? cleanRows.get(value) : undefined;
  return text === undefined ? value : JSON.parse(text);
}

// `unknown` (#1590): this process does not hold the key and the store may. An
// undo then FORGETS it here, and never deletes the row it did not read.
function holdMinted(handle, realmId, key, present, value, unknown,
                    resident) {
  if (!writeScope.active() || !handle) {
    return;
  }
  const noted = key === null || key === undefined ? '' : String(key);
  const image = present
    ? { present: true, value: cleanOf(value) }
    : { present: false, unknown: !!unknown, resident: !!resident };
  writeScope.remember('m', String(handle) + '\u0000' +
    String(realmId || '') + '\u0000' + noted, image);
}

// THE SAME, AGAINST A NAMED REALM RATHER THAN THE AMBIENT ONE. `realmMap(id)`
// hands out a partition BY NAME, and a write through it belongs to that realm
// however the ambient one happens to be set — a sweep walks every realm from
// outside all of them, and journalling those deletes against the default realm
// would leave the rows it removed standing in every other realm's store.
function noteWriteIn(handle, realmId, key) {
  log.debug("Entering noteWriteIn().");
  if (handle && !persistObserver && writeScope.active()) {
    // NO STORE HOLDS MINTED ROWS HERE (memory, ldif), so nothing journals
    // this write — and a unit of work still owns it (#1590 P1), or its abort
    // would pass over the image `holdMinted()` kept. Released at once: no
    // save will carry it, so the frame is the unit's until the unit ends.
    const demand = String(handle) + '\u0000' +
      String(realmId === undefined || realmId === null ? '' : realmId) +
      '\u0000' + (key === undefined || key === null ? '' : String(key));
    writeScope.wrote('m', demand);
    writeScope.releaseKey('m', demand);
  }
  if (!handle || !persistObserver) {
    log.debug("Leaving noteWriteIn().");
    return;
  }
  try {
    persistObserver(handle, realmId, key === undefined ? null : key);
  } catch (e) {
    // SWALLOWED DELIBERATELY. This runs inside `sessions.set()`, which runs
    // inside a sign-in. A store that cannot journal its write must not fail
    // the request that made it — the same argument persistence.js makes about
    // a failed flush, one layer down.
    log.error(errorCodes.tag('STS-CORE-0023') +
              'realms: "' + handle + '" could not report a write: ' +
              e.message);
  }
  log.debug("Leaving noteWriteIn().");
}

// The handles, for the readers named above. The rows themselves rather than
// copies of them, because they carry the three accessor functions and a copy
// would be a second object claiming to be the same store.
/**
 * Returns every declared persistable store's handle row, in declaration
 * order.
 *
 * @returns the rows, each with its accessors
 */
function handles() {
  log.debug("Entering handles().");
  log.debug("Leaving handles().");
  return declaredHandles.slice();
}

// One row by name, or null. What a restore uses to find the store a stored
// handle belongs to — a handle in the store that nothing declares is an older
// build's row, and answering null is what lets the restore say so and move on
// rather than throwing on somebody else's data.
/**
 * Finds one declared store's handle row by name.
 *
 * @param name - the handle
 * @returns the row, or null when nothing declares it
 */
function handleFor(name) {
  log.debug("Entering handleFor().");
  log.debug("Leaving handleFor().");
  return declaredHandles.find(function (row) {
    return row.handle === String(name);
  }) || null;
}

// ---------------------------------------------------------------------------
// MUTATING ARRAY MEMBERS. Wrapped for a DECLARED array so that `push` and
// `shift` are seen — see the long comment in arr()'s `get` trap, which is
// where this list is used and why it exists.
// ---------------------------------------------------------------------------
const MUTATORS = ['push', 'pop', 'shift', 'unshift', 'splice', 'sort',
                  'reverse', 'fill', 'copyWithin'];

// ---------------------------------------------------------------------------
// THE PARTITION A REALM ID NAMES, and it exists because of a bug it already
// caught: `keyed()`'s internal Map is keyed by the id STRING, a write lands
// under `currentId()` — which is `'default'` in the default realm — and an
// empty string is a perfectly ordinary way to spell "the default realm"
// everywhere else in this service (it is what `prefixOf()` answers, and it is
// what a stored row carries for a shared store). Handing `''` to `per.of()`
// therefore built a SECOND, empty partition beside the real one, and the dump
// of a store somebody had just written to came back empty.
//
// **AN ID THIS PROCESS HAS NOT HEARD OF IS ITS OWN PARTITION, NOT THE DEFAULT
// REALM'S (2026-09-14).** This read `(get(realmId) || DEFAULT_REALM).id`, which
// normalised the empty string and ALSO sent every unknown id to the default
// realm. In a dispatched service a replicated row is often applied before the
// realm it belongs to has reached this process — a realm's stream, session or
// token is minted milliseconds after the realm is created, and the change log
// carries both — so `restore()` wrote it into the DEFAULT partition, the next
// in-place edit there journalled it as a default-realm row, and every process
// adopted it. Measured on a dispatch run: forty other realms' own Shared
// Signals receiver streams in the default realm, so every default-realm event
// was pushed forty-two times and forty of the pushes were refused and queued
// for ever. Keyed by the raw id, the rows wait in the partition the realm will
// use when it arrives.
// ---------------------------------------------------------------------------
function partitionId(realmId) {
  log.debug("Entering partitionId().");
  const id = String(realmId || '');
  log.debug("Leaving partitionId().");
  return !id || id === DEFAULT_ID ? DEFAULT_ID : id;
}

// ---------------------------------------------------------------------------
// WHETHER A STORED OR REPLICATED ROW MAY BE WRITTEN INTO A REALM'S PARTITION.
//
// False only for a realm this process REMOVED and has not defined again. A row
// for it arriving after the purge — replication is behind the removal by up to
// a poll interval — would otherwise rebuild the partition the purge emptied,
// and a realm defined again under the same id would inherit it, which is the
// one surprise `remove()`'s purges exist to prevent. An id this process has
// never heard of is accepted: that is the realm that has not arrived yet.
// `retired` itself is declared beside `purges`, above `create()` and
// `remove()`.
// ---------------------------------------------------------------------------
function acceptsRows(realmId) {
  log.debug("Entering acceptsRows().");
  log.debug("Leaving acceptsRows().");
  return !retired.has(partitionId(realmId));
}

/**
 * Builds a per-realm value lazily, one per realm, purged with the realm.
 *
 * @param factory - called with the realm record to make its value
 * @param onLookup - optional; called with whether each lookup found a value
 * @returns a function answering the ambient realm's value, with `of(id)`
 *   for a named realm and `existing()` for the underlying Map
 */
function keyed(factory, onLookup) {
  log.debug("Entering keyed().");
  const per = new Map();
  // `onLookup(hit)` (#74): a cache built on this reports each lookup to the
  // cache registry (`cache_registry.js`). Optional; it must be cheap, because
  // it is on the path of every property read of `helpers.js`'s STS proxy.
  const observe = typeof onLookup === 'function' ? onLookup : null;
  onRemove(function (id) { per.delete(id); });
  // And forgotten with a realm never defined here (#1938). See onForget().
  onForget(function (id) { per.delete(id); });
  function forCurrent() {
    log.debug("Entering forCurrent().");
    const id = currentId();
    const held = per.has(id);
    if (!held) {
      per.set(id, factory(current()));
    }
    if (observe) {
      observe(held);
    }
    log.debug("Leaving forCurrent().");
    return per.get(id);
  }
  forCurrent.of = function (id) {
    log.debug("Entering of().");
    const held = per.has(id);
    if (!held) {
      const realm = get(id);
      // A partition for a realm not defined here (#1938): its rows came
      // first, and `forgetUnarrived()` judges them at the next realm read.
      if (!realm && forgettable(id)) {
        unarrived.add(String(id));
      }
      per.set(id, factory(realm || DEFAULT_REALM));
    }
    if (observe) {
      observe(held);
    }
    log.debug("Leaving of().");
    return per.get(id);
  };
  forCurrent.existing = function () {
    log.debug("Entering existing().");
    log.debug("Leaving existing().");
    return per;
  };
  log.debug("Leaving keyed().");
  return forCurrent;
}

// A Map, per realm. Every member of the Map interface is delegated, including
// the iterator — `for (const [k, v] of store)` is a shape this codebase uses.
//
// ---------------------------------------------------------------------------
// A SECONDARY INDEX, KEPT BY THE PARTITION ITSELF (#766, 2026-10-20).
//
// `options.indexBy(value, key)` answers the index keys a record is filed
// under (an array of strings, possibly empty), and `lookup(indexKey)` answers
// the keys of the ambient realm's records filed under one. It is kept by the
// partition Map, in its own `set`, `delete` and `clear`, because every way a
// record enters or leaves a store ends there — the facade, the journalling
// view, a restore and a row another process wrote (the handle's `restore` and
// `remove`, `reconciledRestore()`) — so no door can forget it, and a store
// that offers no `indexBy` gets a plain Map as before.
//
// **AN INDEXED FIELD CHANGES ONLY THROUGH `set`.** A record mutated in place
// is not re-filed; the owner's `indexBy` names fields that never change on
// a record (a token's `username` and `sub`), or the owner writes it back.
// ---------------------------------------------------------------------------
// A HOT PATH, ALL OF IT: `file()`, `unfile()`, `indexKeysOf()`, `set()`,
// `delete()`, `clear()` and `lookup()` run on every write to an indexed
// store and every question asked of one, so none has an Entering/Leaving
// pair — the exception the code style allows, stated as it requires.
class IndexedMap extends Map {
  constructor(indexBy) {
    super();
    this.indexBy = indexBy;
    /** @type {Map<string, Set<any>>} */
    this.byIndex = new Map();
  }

  indexKeysOf(value, key) {
    let keys = [];
    try {
      keys = value === undefined ? [] : (this.indexBy(value, key) || []);
    } catch {
      // A record the owner cannot index is filed under nothing; it is still
      // in the Map, so a walk finds it. A hot path (above): no logger line.
      keys = [];
    }
    return keys;
  }

  file(value, key) {
    this.indexKeysOf(value, key).forEach((ik) => {
      if (!ik) {
        return;
      }
      let held = this.byIndex.get(ik);
      if (!held) {
        held = new Set();
        this.byIndex.set(ik, held);
      }
      held.add(key);
    });
  }

  unfile(value, key) {
    this.indexKeysOf(value, key).forEach((ik) => {
      const held = this.byIndex.get(ik);
      if (held) {
        held.delete(key);
        if (!held.size) {
          this.byIndex.delete(ik);
        }
      }
    });
  }

  set(key, value) {
    if (super.has(key)) {
      this.unfile(super.get(key), key);
    }
    super.set(key, value);
    this.file(value, key);
    return this;
  }

  delete(key) {
    if (super.has(key)) {
      this.unfile(super.get(key), key);
    }
    return super.delete(key);
  }

  clear() {
    this.byIndex.clear();
    super.clear();
  }

  lookup(indexKey) {
    const held = this.byIndex.get(String(indexKey));
    return held ? Array.from(held) : [];
  }

  // How many are filed there, and the first few, without copying the rest.
  lookupCount(indexKey) {
    const held = this.byIndex.get(String(indexKey));
    return held ? held.size : 0;
  }

  lookupFirst(indexKey, limit) {
    const out = [];
    const held = this.byIndex.get(String(indexKey));
    if (held && limit > 0) {
      for (const key of held) {
        out.push(key);
        if (out.length >= limit) {
          break;
        }
      }
    }
    return out;
  }
}

// ---------------------------------------------------------------------------
// THE INDEX OF WHAT AN ON-DEMAND STORE HOLDS (#2614, 2026-12-24).
//
// `lookup()` answers the store's rows AND the held ones filed under a key,
// and found the held ones by walking everything held: twenty thousand
// records, each asked for its index keys, for every question. That walk was
// two thirds of what `ssf.internal-poll` held a request worker for, 70 ms a
// question and five questions an event.
//
// So the cache is indexed, from THE FIRST QUESTION ASKED OF IT while it is a
// cache: a store nobody looks up pays nothing, and one still held whole
// keeps no index (#823 ran out of heap on one over two million rows). It is
// bounded by the cache it is an index of. A key filed once, which most are
// (a session, a set, a key thumbprint), is held bare and not in a Set.
//
// **WHAT IS ANSWERED IS CHECKED AGAINST THE RECORD**, so a record edited in
// place since it was filed is not answered under a key it no longer has.
// One edited in place into a NEW key is found once it is written, as the
// store's own index finds it.
// ---------------------------------------------------------------------------
// A HOT PATH, as `IndexedMap` is: no Entering/Leaving pair in any of it.
class DemandMap extends Map {
  constructor(indexBy) {
    super();
    this.indexBy = indexBy;
    /** @type {Map<string, any> | null} */
    this.filed = null;
  }

  indexKeysOf(value, key) {
    try {
      return value === undefined ? [] : (this.indexBy(value, key) || []);
    } catch {
      // A record the owner cannot index is filed under nothing, as a walk
      // passed it over. A hot path (above): no logger line.
      return [];
    }
  }

  file(value, key) {
    this.indexKeysOf(value, key).forEach((ik) => {
      const held = this.filed.get(ik);
      if (held instanceof Set) {
        held.add(key);
      } else if (held === undefined) {
        this.filed.set(ik, key);
      } else if (held !== key) {
        this.filed.set(ik, new Set([held, key]));
      }
    });
  }

  drop(ik, key) {
    const held = this.filed.get(ik);
    if (held instanceof Set) {
      held.delete(key);
      if (!held.size) {
        this.filed.delete(ik);
      }
    } else if (held === key) {
      this.filed.delete(ik);
    }
  }

  unfile(value, key) {
    this.indexKeysOf(value, key).forEach((ik) => {
      this.drop(ik, key);
    });
  }

  set(key, value) {
    if (this.filed) {
      const old = super.get(key);
      if (old !== undefined && old !== value) {
        this.unfile(old, key);
      }
      this.file(value, key);
    }
    return super.set(key, value);
  }

  delete(key) {
    if (this.filed && super.has(key)) {
      this.unfile(super.get(key), key);
    }
    return super.delete(key);
  }

  clear() {
    if (this.filed) {
      this.filed.clear();
    }
    super.clear();
  }

  filedUnder(indexKey) {
    if (!this.filed) {
      this.filed = new Map();
      this.forEach((value, key) => {
        this.file(value, key);
      });
    }
    const held = this.filed.get(indexKey);
    if (held === undefined) {
      return [];
    }
    return (held instanceof Set ? Array.from(held) : [held])
      .filter((key) => {
        if (super.has(key) &&
            this.indexKeysOf(super.get(key), key).indexOf(indexKey) >= 0) {
          return true;
        }
        this.drop(indexKey, key);
        return false;
      });
  }
}

// The JSDoc (#50) says what a caller holds: a Map, plus `realmMap()`. The
// facade is built as a plain object with the iterator attached afterwards,
// which the checker cannot see as a Map, so the return is cast.
/**
 * Makes a Map partitioned by realm, answering the ambient realm's Map.
 *
 * @param {any} [options]
 * @returns {Map<any, any> & { realmMap: (id?: any) => Map<any, any>,
 *   dropHeld: (realmId: string, key: string) => boolean,
 *   lookup: (indexKey: string, must?: boolean, every?: boolean) => any[],
 *   lookupOrThrow: (indexKey: string) => any[], onDemandLive: () => boolean,
 *   lookupCount: (indexKey: string) => number,
 *   lookupFirst: (indexKey: string, limit: number) => any[],
 *   lookupEntries: (indexKey: string) =>
 *     { key: any, origin: string, own: boolean, value: any }[],
 *   scan: (fn: (value: any, key: any) => void) => void,
 *   scanAsync: (fn: (value: any, key: any) => void | boolean) =>
 *     Promise<void>,
 *   pageFrom: (after: string) =>
 *     { rows: { key: any, value: any }[], next: string },
 *   warm: (keys: any[]) => Promise<void>, peek: (k: any) => any,
 *   getOrThrow: (k: any) => any,
 *   lookupEntriesAsync: (indexKey: string, limit?: number) =>
 *     Promise<{ key: any, origin?: string, own?: boolean, value: any }[]>,
 *   lookupPageAsync: (indexKey: string,
 *     options?: { also?: string, after?: string }) =>
 *     Promise<{ entries: { key: any, value: any }[], next: string,
 *       unopened: number }>,
 *   newestAsync: (limit: number) =>
 *     Promise<{ key: any, value: any }[] | null>,
 *   countAsync: () => Promise<number | null>,
 *   countEstimateAsync: () => Promise<{ count: number, exact: boolean }> }}
 */
// The rows `pageFrom()` answers per page of a map held whole: a durable
// job's slice, the size of an on-demand store's page.
const PAGE_FROM_ROWS = CommonProperties.PAGE_FROM_ROWS;

function map(options) {
  log.debug("Entering map().");
  const indexBy = options && typeof options.indexBy === 'function'
    ? options.indexBy : null;
  // AN ON-DEMAND STORE KEEPS NO INDEX OF ITSELF IN MEMORY (#820): its index
  // is `sts_minted_index`, and only what is held is indexed here, once it is
  // asked (`DemandMap`). Until its index is complete it is held WHOLE — two
  // million refresh and grant tokens on 8081 — and a family-to-keys Map over
  // all of them cost every process hundreds of MB: the first start of #823
  // ran out of heap.
  const per = keyed(function () {
    if (!indexBy) {
      return new Map();
    }
    return options && options.onDemand ? new DemandMap(indexBy)
      : new IndexedMap(indexBy);
  });
  // `reconcile`, for a per-realm store partly built from code — see the
  // contract above sharedMap(). The two accessors below ask it exactly as
  // sharedMap()'s do, through the same two functions, with the realm the row
  // belongs to as a last argument a shared store has no use for.
  const reconcile = (options && options.reconcile) || {};
  const handleName = String((options && options.persist) || '(undeclared)');
  // `editedInPlace` and `beside` (#1590): see `noteClean()`. `beside(realm,
  // key)` is for a store whose rows this process may hold outside its Map
  // (the session window): `{ partial, present, value }`, `partial` false
  // while the Map is the whole store.
  const editedInPlace = !!(options && options.editedInPlace);
  const beside = options && typeof options.beside === 'function'
    ? options.beside : null;
  // The value a write is about to replace, as `holdMinted()` takes it. Hot
  // path: every write. No Entering/Leaving pair.
  function holdBefore(realmId, target, k) {
    if (!writeScope.active()) {
      return;
    }
    if (target.has(k)) {
      holdMinted(handle, realmId, k, true, target.get(k));
      return;
    }
    const near = beside ? beside(realmId, String(k)) : null;
    if (near && near.present) {
      holdMinted(handle, realmId, k, true, near.value);
      return;
    }
    // A key with a write not yet committed and not held is a delete, and so
    // known to be absent.
    const unknown = (demandOn() || !!(near && near.partial)) &&
      !(onDemandReader &&
        onDemandReader.journalled(handleName, realmId, k));
    // Whether a key-resident store's keys held it, before this write.
    const digest = unknown && keysResident ? digestOf(realmId, k) : null;
    holdMinted(handle, realmId, k, false, undefined, unknown,
               !!digest && residentPer.of(realmId).has(digest));
  }
  const handle = declareHandle(options, 'map', {
    noteClean: function (value) {
      log.debug("Entering noteClean().");
      if (editedInPlace) {
        noteClean(value);
      }
      log.debug("Leaving noteClean().");
    },
    // Every key in the realm's own partition. `per.of(id)` rather than `per()`
    // so that a flush does not have to be inside the realm to read it — which
    // it is anyway, but a dump that depends on ambient state is a dump that
    // silently returns the default realm's rows when somebody forgets.
    dump: function (realmId) {
      log.debug("Entering dump().");
      const out = [];
      per.of(partitionId(realmId)).forEach(function (v, k) {
        out.push({ key: k, value: v });
      });
      log.debug("Leaving dump().");
      return out;
    },
    partition: function (realmId) {
      log.debug("Entering partition().");
      log.debug("Leaving partition().");
      return per.of(partitionId(realmId));
    },
    // A key another process wrote, or this one restored: forgotten as
    // absent (#820 part 2). Called by the appliers whether or not the row is
    // held. A no-op for a store that is not on demand.
    forgetAbsent: function (realmId, k) {
      log.debug("Entering forgetAbsent().");
      if (absentPer) {
        absentPer.of(partitionId(realmId)).delete(k);
        unreadPer.of(partitionId(realmId)).delete(k);
      }
      warming.forEach(function (touched) {
        touched.add(partitionId(realmId) + '\u0000' + k);
      });
      log.debug("Leaving forgetAbsent().");
    },
    // A key-resident store's digests (#820 part 2): `add` for a row read
    // at a start or changed by another process, `clear` before a start's
    // load. A no-op for any other store.
    residentAdd: function (realmId, digest) {
      log.debug("Entering residentAdd().");
      if (residentPer && digest) {
        residentPer.of(partitionId(realmId)).add(String(digest));
      }
      log.debug("Leaving residentAdd().");
    },
    residentRemove: function (realmId, digest) {
      log.debug("Entering residentRemove().");
      if (residentPer && digest) {
        residentPer.of(partitionId(realmId)).delete(String(digest));
      }
      log.debug("Leaving residentRemove().");
    },
    residentClear: function () {
      log.debug("Entering residentClear().");
      if (residentPer) {
        list().concat([DEFAULT_REALM]).forEach(function (one) {
          residentPer.of(partitionId(one.id)).clear();
        });
      }
      log.debug("Leaving residentClear().");
    },
    read: function (realmId, k) {
      log.debug("Entering read().");
      const m = per.of(partitionId(realmId));
      log.debug("Leaving read().");
      return m.has(k) ? { present: true, value: m.get(k) } : { present: false };
    },
    // NOT `set`, and the difference is the point: this writes without
    // journalling, because what a restore just read out of the store is the
    // one thing that must not be written straight back into it.
    restore: function (realmId, k, v) {
      log.debug("Entering restore().");
      if (!acceptsRows(realmId)) {
        log.debug("Leaving restore(). The realm was removed here.");
        return;
      }
      const target = per.of(partitionId(realmId));
      reconciledRestore(handleName, reconcile, target, k, v,
                        partitionId(realmId));
      if (editedInPlace) {
        noteClean(target.get(k));
      }
      log.debug("Leaving restore().");
    },
    // WHAT A REPLICATED DELETE REACHES. It is a fourth accessor rather than a
    // `restore(…, undefined)` because "the value is undefined" and "the key is
    // gone" are different states, and a store that could not tell them apart
    // would answer `has(k) === true` for a key another process deleted.
    remove: function (realmId, k) {
      log.debug("Entering remove().");
      reconciledRemove(handleName, reconcile, per.of(partitionId(realmId)), k,
                       partitionId(realmId));
      log.debug("Leaving remove().");
    }
  });
  // ------------------------------------------------------------------------
  // `realmMap()` HANDS OUT A JOURNALLING VIEW AND NOT THE BARE Map
  // (2026-09-08).
  //
  // It used to return `per()` itself, and a write through it was invisible to
  // the journal — so it never reached the persistence store, never became a
  // change row, and never arrived in any other process. Every OTHER door on
  // this facade calls `noteWrite()`; this one was the hole, and it was not
  // theoretical: `authn.js` creates a RELYING PARTY session through it (the
  // console's and the portal's own sessions, since both surfaces became OpenID
  // Connect clients), expires a presented session through it, and sweeps every
  // realm's expired sessions through it. In the request-worker pool that is a
  // session the worker that minted it can see and no other worker can — the
  // console signed somebody in and `GET /admin-api/sessions`, which fans out,
  // listed no such session. It was equally wrong in one process: the rows were
  // simply never written, so nothing survived a restart and no delete was ever
  // recorded against a row that had been.
  //
  // A PROXY RATHER THAN A HAND-WRITTEN FACADE, because this really must be a
  // Map: callers read `.size`, iterate it with `for…of`, and hand it to code
  // that does either. Proxying the real Map keeps every one of those exact and
  // wraps only the three members that mutate. `set()` answers with the PROXY
  // and not the target, so a chained `set().set()` stays journalled.
  //
  // The realm is captured HERE rather than read at write time, for
  // `noteWriteIn()`'s reason: `realmMap(id)` means that realm's partition, and
  // the caller may well write to it from outside any realm at all.
  // ------------------------------------------------------------------------
  function viewOf(realmId, target) {
    log.debug("Entering viewOf().");
    if (!handle) {
      log.debug("Leaving viewOf().");
      // A store nothing persists, so there is nothing to wrap and the bare
      // Map is both correct and cheaper. `realms.map()` with no `persist` is
      // the ordinary case — the embedded directory is one — and it must not
      // pay for a Proxy on every entry it holds. A PERSISTED store with no
      // store open (memory, ldif) is wrapped since #1590 P1: a unit of work
      // puts its rows back.
      return target;
    }
    const view = new Proxy(target, {
      get: function (t, prop) {
        log.debug("Entering get().");
        const value = Reflect.get(t, prop, t);
        if (typeof value !== 'function') {
          log.debug("Leaving get().");
          return value;
        }
        if (prop === 'set') {
          log.debug("Leaving get().");
          return function (k, v) {
            // Hot path: a realmMap set. No Entering/Leaving pair.
            holdBefore(realmId, t, k);
            t.set(k, v);
            if (editedInPlace) {
              noteClean(v);
            }
            noteWriteIn(handle, realmId, k);
            return view;
          };
        }
        if (prop === 'delete') {
          log.debug("Leaving get().");
          return function (k) {
            holdBefore(realmId, t, k);
            const gone = t.delete(k);
            // Reported whether or not the key was there, for `delete()`'s
            // reason on the facade above.
            noteWriteIn(handle, realmId, k);
            return gone;
          };
        }
        if (prop === 'clear') {
          log.debug("Leaving get().");
          return function () {
            t.forEach(function (v, k) {
              holdMinted(handle, realmId, k, true, v);
              noteWriteIn(handle, realmId, k);
            });
            return t.clear();
          };
        }
        log.debug("Leaving get().");
        return value.bind(t);
      }
    });
    log.debug("Leaving viewOf().");
    return view;
  }

  // -------------------------------------------------------------------------
  // ON DEMAND (#820, 2026-10-21). With `options.onDemand` and a reader that
  // is `active()`, the realm's Map is a bounded CACHE over `sts_minted`: a
  // key it does not hold is read from the store by key and kept, and the
  // oldest keys are dropped past `onDemand.maxEntries` — never one the
  // minted journal still holds, because the flush reads a journalled key's
  // value from here and would take its absence for a delete. A journalled
  // key that is NOT held is a delete not yet written, and reads as absent
  // rather than from the store, where the old row still is. `forEach`,
  // `size` and the rest see only what is held: a store declared on-demand
  // is not walked for what it holds, and `lookup()` asks the index.
  // -------------------------------------------------------------------------
  const onDemand = !!(options && options.onDemand);
  // -------------------------------------------------------------------------
  // STRICT (#3147): `onDemand: { strict: true }`, for a store whose row is a
  // REFUSAL, where "not there" lets something in. Every other on-demand
  // store refuses what it does not find, so a read that fails answers
  // absent; here it THROWS out of `get()`, and the caller says what not
  // knowing means. An index question (`lookup()`) is not strict: such a
  // store is asked by key, and `lookupOrThrow()` is the one that is. NOT
  // ASKED BEFORE THE RESTORE where it is also key-resident: until
  // `loadResidentKeys()` has run, every key is absent. `server.js` restores
  // before it binds a listener, and a request worker before it takes a
  // request.
  // -------------------------------------------------------------------------
  const strict = onDemand && options.onDemand.strict === true;
  const demandBound = onDemand && Number(options.onDemand.maxEntries) > 0
    ? Math.floor(Number(options.onDemand.maxEntries)) : 20000;
  function demandOn() {
    return onDemand && !!onDemandReader && onDemandReader.active(handleName);
  }
  // -------------------------------------------------------------------------
  // WHAT THE STORE SAID IS NOT THERE (#820 part 2): a key read and found
  // absent is remembered for `ABSENT_MS`, at most `demandBound` of them, so a
  // question that is usually "no" — is this token revoked? — is not a read
  // of the store per request. A stale "no" would be a wrong answer, so
  // everything that can make a remembered key present forgets it: a write
  // here (`set()`), and another process's change, which the appliers in
  // `persistence_minted.js` report through the handle's `forgetAbsent()`
  // even when they skip the row. The bound in time is the backstop.
  // -------------------------------------------------------------------------
  const absentPer = onDemand ? keyed(function () {
    return new Map();
  }) : null;
  // -------------------------------------------------------------------------
  // WHAT COULD NOT BE READ (#3219), apart from what is absent: a read that
  // failed, or a row that will not open, is remembered for `UNREAD_MS`, at
  // most `demandBound` of them, and not asked for again until then. Each ask
  // holds the event loop for the bridge's round trip, and a row that will
  // not open stays so. Meanwhile a strict question throws and a plain one
  // answers absent, as the read itself did; a key-resident digest is kept.
  // Whatever forgets a remembered absence forgets this, and a delete does.
  // -------------------------------------------------------------------------
  const unreadPer = onDemand ? keyed(function () {
    return new Map();
  }) : null;
  // Hot path: every on-demand miss. No Entering/Leaving pair.
  function unreadKnown(k) {
    const unread = unreadPer();
    const until = unread.get(k);
    if (until === undefined) {
      return false;
    }
    if (until > Date.now()) {
      return true;
    }
    unread.delete(k);
    return false;
  }
  // Hot path: every read that failed. No Entering/Leaving pair.
  function unreadNote(k) {
    const unread = unreadPer();
    unread.delete(k);
    unread.set(k, Date.now() + UNREAD_MS);
    if (unread.size > demandBound) {
      unread.delete(unread.keys().next().value);
    }
  }
  // -------------------------------------------------------------------------
  // KEY-RESIDENT (#820 part 2): `onDemand: { keysResident: true }`. The
  // process holds the KEY COLUMN of every live row — the keyed digest the
  // store files a row under, loaded at a start without reading one body —
  // and no records beyond the bounded cache. A key whose digest is not held
  // is absent, answered without the store; one that is is read. For a store
  // whose question is membership on a hot path with keys that are usually
  // absent — `admin_stats.revokedJtis`: is this token revoked? — where a
  // read per question would be a read per request. `has()` is answered from
  // the digests alone, with no read; `get()` reads a held digest's row.
  // `size` is the count of digests. They are kept EXACT by every change: a
  // write or delete here, and another process's, which the appliers read to
  // learn whether it was a write or a delete (`residentAdd`/`residentRemove`
  // in `persistence_minted.js`). What only the store's expiry purge removes
  // stays until a read finds it gone — a row past its own expiry, which a
  // store declares only where an expired row answers like an absent one.
  // -------------------------------------------------------------------------
  const keysResident = onDemand && options.onDemand.keysResident === true;
  const residentPer = keysResident ? keyed(function () {
    return new Set();
  }) : null;
  // Hot path: every key-resident question. No Entering/Leaving pair.
  function digestOf(realmId, k) {
    return typeof onDemandReader.digestOf === 'function'
      ? onDemandReader.digestOf(handleName, realmId, k) : null;
  }
  // THE KEYS A CHANGE TOUCHED WHILE A WARM-UP WAS READING (`warm()`), one
  // Set per warm-up in flight: its answer for such a key may predate the
  // change, so it is not held. Filled by `forgetAbsent()`, which the
  // appliers call for every change to a row this process does not hold.
  const warming = new Set();
  // Hot path: every on-demand miss. No Entering/Leaving pair.
  function absentKnown(k) {
    const absent = absentPer();
    const until = absent.get(k);
    if (until === undefined) {
      return false;
    }
    if (until > Date.now()) {
      return true;
    }
    absent.delete(k);
    return false;
  }
  // Hot path: every on-demand miss. No Entering/Leaving pair.
  function absentNote(k) {
    const absent = absentPer();
    absent.delete(k);
    absent.set(k, Date.now() + ABSENT_MS);
    if (absent.size > demandBound) {
      absent.delete(absent.keys().next().value);
    }
  }
  // Hot path: every on-demand write and read. No Entering/Leaving pair.
  function demandTrim(realmId, target) {
    if (target.size <= demandBound) {
      return;
    }
    for (const key of target.keys()) {
      if (target.size <= demandBound) {
        break;
      }
      if (!onDemandReader.journalled(handleName, realmId, key)) {
        target.delete(key);
      }
    }
  }
  // Hot path: every on-demand read. No Entering/Leaving pair.
  // `must` asks as a strict store is asked, for the one question.
  function demandGet(k, must) {
    const target = per();
    if (target.has(k) || !demandOn()) {
      return target.get(k);
    }
    const realmId = partitionId(currentId());
    if (onDemandReader.journalled(handleName, realmId, k)) {
      return undefined;
    }
    let digest = null;
    if (keysResident) {
      digest = digestOf(realmId, k);
      if (digest && !residentPer().has(digest)) {
        return undefined;
      }
    } else if (absentKnown(k)) {
      return undefined;
    }
    const hard = strict || !!must;
    if (unreadKnown(k)) {
      if (hard) {
        throw new Error('the on-demand store "' + handleName + '" could not ' +
                        'be read a moment ago');
      }
      return undefined;
    }
    let found = null;
    try {
      found = onDemandReader.read(handleName, realmId, k, hard);
    } catch (e) {
      log.debug("Caught in demandGet(): " + ((e && e.message) || e));
      unreadNote(k);
      throw e;
    }
    if (!found || !found.present) {
      // Only the store's own "absent" is remembered as that.
      if (!found || found.present !== false) {
        unreadNote(k);
      } else if (digest) {
        residentPer().delete(digest);
      } else {
        absentNote(k);
      }
      return undefined;
    }
    target.set(k, found.value);
    demandTrim(realmId, target);
    return found.value;
  }

  // The keys held here that are filed under an index value.
  function heldUnder(target, indexKey) {
    log.debug("Entering heldUnder().");
    let held = [];
    if (typeof target.lookup === 'function') {
      held = target.lookup(indexKey);
    } else if (demandOn() && typeof target.filedUnder === 'function') {
      held = target.filedUnder(indexKey);
    } else if (indexBy) {
      // An on-demand store still held whole: a walk of it, which is what the
      // callers did before #820 (`membersOf()` walked every token at a
      // revoke).
      target.forEach(function (value, key) {
        let keys = [];
        try {
          keys = indexBy(value, key) || [];
        } catch (e) {
          log.debug("Caught in heldUnder(): " + ((e && e.message) || e));
          keys = [];
        }
        if (keys.indexOf(indexKey) >= 0) {
          held.push(key);
        }
      });
    }
    log.debug("Leaving heldUnder(). " + held.length + " key(s).");
    return held;
  }

  // Whether a held record is filed under one more index value. Hot path (a
  // record at a time): no Entering/Leaving pair.
  function heldAlso(target, key, indexKey) {
    try {
      return !!indexBy &&
        (indexBy(target.get(key), key) || []).indexOf(indexKey) >= 0;
    } catch {
      // A record the owner cannot index is filed under nothing.
      return false;
    }
  }

  const facade = {
    // FORGET A HELD ROW WITHOUT JOURNALING A DELETE (#883). The flush reads
    // a journalled key from this map and writes a delete when it is gone, so
    // a key the journal still holds is left where it is. A store with no
    // reader is not journalled. Returns whether the bare map lost the key.
    dropHeld: function (realmId, key) {
      log.debug("Entering dropHeld().");
      const id = partitionId(realmId);
      const k = key === undefined || key === null ? '' : String(key);
      if (onDemandReader &&
          typeof onDemandReader.journalled === 'function' &&
          onDemandReader.journalled(handleName, id, k)) {
        log.debug("Leaving dropHeld(). Still journalled.");
        return false;
      }
      const gone = per.of(id).delete(k);
      log.debug("Leaving dropHeld(). " + gone);
      return gone;
    },
    // The keys of the ambient realm's records filed under one index key
    // (`options.indexBy`, #766); empty for a store that has no index. On
    // demand, the index's rows as well (#820): each kept as it is read, a
    // key held here as it is, and a delete not yet written left out.
    lookup: function (indexKey, must, every) {
      log.debug("Entering lookup().");
      const target = per();
      const held = heldUnder(target, indexKey);
      if (!demandOn() || typeof onDemandReader.byIndex !== 'function') {
        log.debug("Leaving lookup().");
        return held;
      }
      const realmId = partitionId(currentId());
      const out = new Set(held);
      let rows = [];
      let unread = null;
      try {
        rows = onDemandReader.byIndex(handleName, realmId, indexKey,
                                      must === true, every === true) || [];
      } catch (e) {
        log.debug("Caught in lookup(): " + ((e && e.message) || e));
        if (must !== true) {
          throw e;
        }
        // What could be read is still answered for, on the error below.
        unread = e;
        rows = (e && e.rows) || [];
      }
      rows
        .forEach(function (row) {
          // ANOTHER PROCESS'S ROW of a `merge: 'own'` store (#1001) is not
          // a key of this Map: it cannot be `get()`, and cached under the
          // bare key it would be written back under THIS origin. It is
          // answered by `lookupEntries()` below, never here.
          if (row.own === false) {
            return;
          }
          if (onDemandReader.journalled(handleName, realmId, row.key)) {
            if (target.has(row.key)) {
              out.add(row.key);
            }
            return;
          }
          if (!target.has(row.key)) {
            target.set(row.key, row.value);
          }
          out.add(row.key);
        });
      demandTrim(realmId, target);
      if (unread) {
        unread.keys = Array.from(out);
        log.debug("Leaving lookup(). Unread; thrown.");
        throw unread;
      }
      log.debug("Leaving lookup(). " + out.size + " key(s).");
      return Array.from(out);
    },
    // `lookup()` for a caller that acts on "there are none": an index that
    // could not be read, a row under it that will not open, or more rows
    // than one question answers, throws. The error's `keys` are the ones
    // that were read, and what is left is somebody's to read a page at a
    // time (`lookupPageAsync()`). `lookup(key, must, true)` asks for every
    // page itself, standing still for each: for a caller with nobody to
    // leave the rest to.
    lookupOrThrow: function (indexKey) {
      log.debug("Entering lookupOrThrow().");
      log.debug("Leaving lookupOrThrow().");
      return facade.lookup(indexKey, true);
    },
    // How many keys `lookup()` would answer, and the first few of them
    // (#3028). A store held whole copies no more than it answers; one on
    // demand asks as `lookup()` does.
    lookupCount: function (indexKey) {
      log.debug("Entering lookupCount().");
      const target = /** @type {any} */ (per());
      const count = target instanceof IndexedMap && !demandOn()
        ? target.lookupCount(indexKey) : facade.lookup(indexKey).length;
      log.debug("Leaving lookupCount(). " + count);
      return count;
    },
    lookupFirst: function (indexKey, limit) {
      log.debug("Entering lookupFirst().");
      const target = /** @type {any} */ (per());
      const out = target instanceof IndexedMap && !demandOn()
        ? target.lookupFirst(indexKey, limit)
        : facade.lookup(indexKey).slice(0, limit);
      log.debug("Leaving lookupFirst(). " + out.length);
      return out;
    },
    // EVERY ROW FILED UNDER AN INDEX VALUE, WITH WHOSE IT IS (#1001,
    // 2026-10-27). `lookup()` answers KEYS, which is the whole answer for a
    // store with one row per key. A `merge: 'own'` store on demand
    // (`admin_stats.users`) has a row per PROCESS for one key, and a reader
    // that wants the person wants all of them: this process's — held, or
    // read from the index and held, as `lookup()` does — and every other
    // origin's, read and handed over with its origin and NOT cached. An
    // entry is `{ key, origin, own, value }`; `origin` is '' for this
    // process's row. Synchronous, for the request paths that ask (a sign-in
    // count, `knownUser()`); a console page that can wait has
    // `lookupEntriesAsync()`.
    lookupEntries: function (indexKey) {
      log.debug("Entering lookupEntries().");
      const target = per();
      const out = [];
      const seen = new Set();
      heldUnder(target, indexKey).forEach(function (key) {
        seen.add(key);
        out.push({ key: key, origin: '', own: true, value: target.get(key) });
      });
      if (!demandOn() || typeof onDemandReader.byIndex !== 'function') {
        log.debug("Leaving lookupEntries(). Held only.");
        return out;
      }
      const realmId = partitionId(currentId());
      (onDemandReader.byIndex(handleName, realmId, indexKey) || [])
        .forEach(function (row) {
          if (row.own === false) {
            out.push({ key: row.key, origin: String(row.origin || ''),
                       own: false, value: row.value });
            return;
          }
          if (seen.has(row.key)) {
            return;
          }
          if (onDemandReader.journalled(handleName, realmId, row.key)) {
            // A write of this key is pending: the Map's value is the truth
            // and the store's row is behind it (or it is deleted).
            if (target.has(row.key)) {
              seen.add(row.key);
              out.push({ key: row.key, origin: '', own: true,
                         value: target.get(row.key) });
            }
            return;
          }
          if (!target.has(row.key)) {
            target.set(row.key, row.value);
          }
          seen.add(row.key);
          out.push({ key: row.key, origin: '', own: true,
                     value: target.get(row.key) });
        });
      demandTrim(realmId, target);
      log.debug("Leaving lookupEntries(). " + out.length + " row(s).");
      return out;
    },
    // THE ROWS A REQUEST IS ABOUT TO ASK FOR, READ IN ONE ASYNCHRONOUS BATCH
    // (2026-10-21): a refresh knows its token's jti, family and register
    // record the moment the token is opened, and asked each one with a
    // synchronous read of the store that held the worker's event loop.
    // Here each key not held, not pending and not known absent is read
    // together with the others, off the event loop, and then held — unless
    // a change to it arrived meanwhile (`warming`), or it is held or
    // pending by then, when the read's answer may be the older one and is
    // dropped. A key the store answers absent is remembered as such. A
    // failed read holds nothing, and the request's own reads ask as they
    // always did. A key-resident store asks only for a key whose digest it
    // holds (2026-10-22, #820): one it does not hold is absent, known
    // without the store, and its `has()` is free anyway — what a warm-up
    // buys there is the BODY, which a writer reading the held value needs.
    warm: async function (keys) {
      log.debug("Entering warm().");
      if (!demandOn() || typeof onDemandReader.readMany !== 'function') {
        log.debug("Leaving warm(). Not here.");
        return;
      }
      const realmId = partitionId(currentId());
      const target = per();
      const wanted = Array.from(new Set((keys || []).filter(function (k) {
        if (k === undefined || k === null || k === '' || target.has(k) ||
            onDemandReader.journalled(handleName, realmId, k)) {
          return false;
        }
        if (unreadKnown(k)) {
          return false;
        }
        if (keysResident) {
          const digest = digestOf(realmId, k);
          return !digest || residentPer().has(digest);
        }
        return !absentKnown(k);
      })));
      if (!wanted.length) {
        log.debug("Leaving warm(). Nothing to read.");
        return;
      }
      const touched = new Set();
      warming.add(touched);
      let found = null;
      const unread = [];
      try {
        found = await onDemandReader.readMany(handleName, realmId, wanted,
                                              unread);
      } catch (e) {
        log.debug("Caught in warm(): " + ((e && e.message) || e));
        found = null;
      } finally {
        warming.delete(touched);
      }
      if (!found) {
        log.debug("Leaving warm(). The read failed.");
        return;
      }
      wanted.forEach(function (k) {
        if (touched.has(realmId + '\u0000' + k) || target.has(k) ||
            onDemandReader.journalled(handleName, realmId, k)) {
          return;
        }
        if (found.has(k)) {
          target.set(k, found.get(k));
        } else if (unread.indexOf(k) >= 0) {
          // There, and it will not open: not remembered as absent.
          unreadNote(k);
        } else if (keysResident) {
          const digest = digestOf(realmId, k);
          if (digest) {
            residentPer().delete(digest);
          }
        } else {
          absentNote(k);
        }
      });
      demandTrim(realmId, target);
      log.debug("Leaving warm(). " + wanted.length + " key(s) asked.");
    },
    // EVERY ROW OF THE AMBIENT REALM, held or not (#820 part 3): for the
    // few walks that must see the whole store — an administrator's
    // revoke-all — where `forEach` sees only what is held. On demand, the
    // held rows first (they are the newest, and a pending write is only
    // here), then the store a page at a time, skipping what was seen and a
    // key with a write not yet committed. Synchronous, through the bridge:
    // a walk of the whole store, for the rare caller that has to. A page
    // that cannot be read throws. Not on demand, `forEach`.
    scan: function (fn) {
      log.debug("Entering scan().");
      const target = per();
      if (!demandOn() || typeof onDemandReader.page !== 'function') {
        target.forEach(function (value, key) {
          fn(value, key);
        });
        log.debug("Leaving scan(). Held whole.");
        return;
      }
      const realmId = partitionId(currentId());
      const seen = new Set();
      Array.from(target.entries()).forEach(function (entry) {
        seen.add(entry[0]);
        fn(entry[1], entry[0]);
      });
      let after = '';
      let pages = 0;
      do {
        const page = onDemandReader.page(handleName, realmId, after);
        pages++;
        (page.rows || []).forEach(function (row) {
          if (seen.has(row.key) ||
              onDemandReader.journalled(handleName, realmId, row.key)) {
            return;
          }
          seen.add(row.key);
          fn(row.value, row.key);
        });
        after = page.next || '';
      } while (after);
      log.debug("Leaving scan(). " + seen.size + " row(s) in " + pages +
                " page(s).");
    },
    // ONE PAGE AFTER A CURSOR (ASVS 5.0.0 8.3.2, #2321's policy half): a
    // walk a durable job makes a page per slice, keeping the cursor in a row
    // of its own, so no one turn and no one run reads the whole store. On
    // demand the page is the store's (`minted.page`, keyed by the stored
    // key, the same on every node), each row as this process holds it where
    // it holds it; the FIRST page also carries the held rows the store has
    // not been written yet (journalled), which a later page could not.
    // Held whole, the realm's keys in order, `PAGE_FROM_ROWS` at a time.
    // A synchronous read of one page, like `scan()`'s.
    pageFrom: function (after) {
      log.debug("Entering pageFrom().");
      const target = per();
      const cursor = String(after || '');
      const rows = [];
      if (!demandOn() || typeof onDemandReader.page !== 'function') {
        const keys = Array.from(target.keys()).map(String).sort();
        let i = 0;
        while (i < keys.length && cursor && keys[i] <= cursor) {
          i++;
        }
        const slice = keys.slice(i, i + PAGE_FROM_ROWS);
        slice.forEach(function (key) {
          rows.push({ key: key, value: target.get(key) });
        });
        const next = i + PAGE_FROM_ROWS < keys.length
          ? slice[slice.length - 1] : '';
        log.debug("Leaving pageFrom(). Held whole: " + rows.length +
                  " row(s).");
        return { rows: rows, next: next };
      }
      const realmId = partitionId(currentId());
      const seen = new Set();
      if (!cursor) {
        Array.from(target.entries()).forEach(function (entry) {
          if (onDemandReader.journalled(handleName, realmId, entry[0])) {
            seen.add(entry[0]);
            rows.push({ key: entry[0], value: entry[1] });
          }
        });
      }
      const page = onDemandReader.page(handleName, realmId, cursor);
      (page.rows || []).forEach(function (row) {
        if (seen.has(row.key)) {
          return;
        }
        seen.add(row.key);
        rows.push({ key: row.key,
                    value: target.has(row.key) ? target.get(row.key)
                                               : row.value });
      });
      log.debug("Leaving pageFrom(). " + rows.length + " row(s).");
      return { rows: rows, next: String(page.next || '') };
    },
    // `scan()` that gives the event loop back between pages (#820): for a
    // walk of the whole store a request is waiting on — an administrator's
    // revoke-all through /admin-api — so the other requests the process is
    // serving are answered between pages instead of after the whole walk.
    // The realm is fixed when it is called. A promise; not on demand, the
    // held rows and then resolved. A `fn` that answers `false` ENDS the walk
    // (#1110): a report reading a store stops at its limit, its time budget
    // or a cancellation, and must not page the rest of the store to get
    // there. Any other answer, `undefined` included, goes on.
    scanAsync: async function (fn) {
      log.debug("Entering scanAsync().");
      const target = per();
      if (!demandOn() || typeof onDemandReader.page !== 'function') {
        for (const entry of Array.from(target.entries())) {
          if (fn(entry[1], entry[0]) === false) {
            log.debug("Leaving scanAsync(). Held whole; stopped.");
            return;
          }
        }
        log.debug("Leaving scanAsync(). Held whole.");
        return;
      }
      const realmId = partitionId(currentId());
      const seen = new Set();
      for (const entry of Array.from(target.entries())) {
        seen.add(entry[0]);
        if (fn(entry[1], entry[0]) === false) {
          log.debug("Leaving scanAsync(). Stopped among the held rows.");
          return;
        }
      }
      let after = '';
      let pages = 0;
      let stopped = false;
      do {
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
        const page = onDemandReader.page(handleName, realmId, after);
        pages++;
        for (const row of (page.rows || [])) {
          if (seen.has(row.key) ||
              onDemandReader.journalled(handleName, realmId, row.key)) {
            continue;
          }
          seen.add(row.key);
          if (fn(row.value, row.key) === false) {
            stopped = true;
            break;
          }
        }
        after = stopped ? '' : (page.next || '');
      } while (after);
      log.debug("Leaving scanAsync(). " + seen.size + " row(s) in " + pages +
                " page(s)" + (stopped ? ", stopped." : "."));
    },
    // -----------------------------------------------------------------------
    // THREE CONSOLE QUESTIONS ASKED WITHOUT HOLDING THE EVENT LOOP
    // (2026-10-22, #820): one index key's rows, the newest rows, and how
    // many there are. On demand they ask the store on the driver's read
    // pool (`persistence_minted.js`), merged with what this process holds
    // as `lookup()` merges it — a held row is the fresher, and a key with a
    // write not yet committed is answered from here or not at all. Held
    // whole, they answer from the Map: the store and the Map are one.
    // -----------------------------------------------------------------------
    // The ambient realm's records filed under one index key, as
    // `[{ key, value }]`, at most `limit` of them where one is given. A
    // store that cannot be asked rejects.
    lookupEntriesAsync: async function (indexKey, limit) {
      log.debug("Entering lookupEntriesAsync().");
      const target = per();
      const most = limit > 0 ? limit : Infinity;
      const out = new Map();
      heldUnder(target, indexKey).forEach(function (key) {
        out.set(key, target.get(key));
      });
      if (!demandOn() || typeof onDemandReader.byIndexAsync !== 'function') {
        log.debug("Leaving lookupEntriesAsync(). Held.");
        return Array.from(out, function (e) {
          return { key: e[0], value: e[1] };
        }).slice(0, most);
      }
      const realmId = partitionId(currentId());
      const rows = await onDemandReader.byIndexAsync(handleName, realmId,
                                                     indexKey, limit);
      // ANOTHER PROCESS'S ROWS of a `merge: 'own'` store (#1001) are handed
      // over as they are, each with its origin, beside this process's; a
      // held row is the fresher only for THIS process's own row.
      const foreign = [];
      (rows || []).forEach(function (row) {
        if (row.own === false) {
          foreign.push({ key: row.key, origin: String(row.origin || ''),
                         own: false, value: row.value });
          return;
        }
        if (out.has(row.key) ||
            onDemandReader.journalled(handleName, realmId, row.key)) {
          return;
        }
        out.set(row.key, row.value);
      });
      const entries = Array.from(out, function (e) {
        return { key: e[0], origin: '', own: true, value: e[1] };
      }).concat(foreign).slice(0, most);
      log.debug("Leaving lookupEntriesAsync(). " + entries.length +
                " row(s).");
      return entries;
    },
    // EVERY RECORD FILED UNDER ONE INDEX KEY, A PAGE AT A TIME (#2614), for a
    // caller that acts on all of them and must not take the first of them
    // for all. The store's rows come in the order of its key column after a
    // cursor (`options.after`), so one already dealt with is passed once and
    // never fills a page again. What this process holds comes with the first
    // page. `options.also` names a second index key the records are filed
    // under as well, so one person's tokens of one client are read without
    // the person's others. Answers `{ entries, next, unopened }`: `next` is
    // '' after the last page, `unopened` how many rows would not open. A
    // store that cannot be asked rejects, with the `entries` held here.
    lookupPageAsync: async function (indexKey, options) {
      log.debug("Entering lookupPageAsync().");
      const asked = options || {};
      const also = asked.also ? String(asked.also) : '';
      const after = String(asked.after || '');
      const target = per();
      const out = new Map();
      if (!after) {
        heldUnder(target, indexKey).forEach(function (key) {
          if (!also || heldAlso(target, key, also)) {
            out.set(key, target.get(key));
          }
        });
      }
      const entriesOf = function () {
        return Array.from(out, function (e) {
          return { key: e[0], value: e[1] };
        });
      };
      if (!demandOn()) {
        log.debug("Leaving lookupPageAsync(). Held.");
        return { entries: entriesOf(), next: '', unopened: 0 };
      }
      const realmId = partitionId(currentId());
      let page = null;
      try {
        page = await onDemandReader.indexPageAsync(handleName, realmId,
          indexKey, { also: also, after: after });
      } catch (e) {
        log.debug("Caught in lookupPageAsync(): " + ((e && e.message) || e));
        throw Object.assign(e, { entries: entriesOf() });
      }
      page.rows.forEach(function (row) {
        // A held row is the fresher, and one deleted here is gone.
        if (target.has(row.key)) {
          out.set(row.key, target.get(row.key));
        } else if (!onDemandReader.journalled(handleName, realmId, row.key)) {
          out.set(row.key, row.value);
        }
      });
      log.debug("Leaving lookupPageAsync(). " + out.size + " row(s).");
      return { entries: entriesOf(), next: page.next,
               unopened: page.unopened };
    },
    // The newest rows of the ambient realm, highest `sortBy` first, as
    // `[{ key, value }]`: the store's newest `limit` and every held row
    // with a write not yet committed (which the store has not got). Null
    // where the store is held whole: the caller walks the Map, as before.
    newestAsync: async function (limit) {
      log.debug("Entering newestAsync().");
      const target = per();
      if (!demandOn() || typeof onDemandReader.newestAsync !== 'function') {
        log.debug("Leaving newestAsync(). Held whole.");
        return null;
      }
      const realmId = partitionId(currentId());
      const rows = await onDemandReader.newestAsync(handleName, realmId,
                                                    limit);
      const out = new Map();
      target.forEach(function (value, key) {
        if (onDemandReader.journalled(handleName, realmId, key)) {
          out.set(key, value);
        }
      });
      (rows || []).forEach(function (row) {
        if (out.has(row.key) ||
            onDemandReader.journalled(handleName, realmId, row.key)) {
          return;
        }
        out.set(row.key, target.has(row.key) ? target.get(row.key)
                                             : row.value);
      });
      log.debug("Leaving newestAsync(). " + out.size + " row(s).");
      return Array.from(out, function (e) {
        return { key: e[0], value: e[1] };
      });
    },
    // How many live rows the ambient realm holds: the store's committed
    // count on demand, the Map's size otherwise. Rejects where the store
    // cannot be asked.
    countAsync: async function () {
      log.debug("Entering countAsync().");
      const target = per();
      if (!demandOn() || typeof onDemandReader.countAsync !== 'function') {
        log.debug("Leaving countAsync(). Held whole.");
        return target.size;
      }
      const n = await onDemandReader.countAsync(handleName,
                                                partitionId(currentId()));
      log.debug("Leaving countAsync(). " + n + ".");
      return n;
    },
    // How many live rows the ambient realm holds, as cheaply as is honest
    // (2026-10-22, #820): the Map's size held whole; on demand the store's
    // planner estimate for a large store and its exact count for a small
    // one (`persistence_minted.js` argues the threshold). `exact` says
    // which. A reader with no estimate answers its exact count. Rejects
    // where the store cannot be asked.
    countEstimateAsync: async function () {
      log.debug("Entering countEstimateAsync().");
      const target = per();
      if (!demandOn()) {
        log.debug("Leaving countEstimateAsync(). Held whole.");
        return { count: target.size, exact: true };
      }
      const realm = partitionId(currentId());
      if (typeof onDemandReader.countEstimateAsync === 'function') {
        const answer = await onDemandReader.countEstimateAsync(handleName,
                                                               realm);
        log.debug("Leaving countEstimateAsync(). " + answer.count +
                  (answer.exact ? "." : " (estimated)."));
        return { count: Number(answer.count) || 0, exact: !!answer.exact };
      }
      if (typeof onDemandReader.countAsync !== 'function') {
        log.debug("Leaving countEstimateAsync(). No count; held size.");
        return { count: target.size, exact: true };
      }
      const n = await onDemandReader.countAsync(handleName, realm);
      log.debug("Leaving countEstimateAsync(). " + n + ".");
      return { count: Number(n) || 0, exact: true };
    },
    // The realm's own Map, for the callers that genuinely want the whole thing
    // (a purge, a sweep across realms, a console page counting them). It is a
    // JOURNALLING VIEW — see viewOf() above.
    realmMap: function (id) {
      log.debug("Entering realmMap().");
      log.debug("Leaving realmMap().");
      return id === undefined
        ? viewOf(currentId(), per())
        // target as before; journal on the RESOLVED id
        : viewOf(partitionId(id), per.of(id));
    },
    // Whether this store is a cache over the store right now (#820): what
    // `size`, `forEach` and the rest see is then only what is held, and a
    // bound kept by walking it is the cache's business, not the caller's.
    onDemandLive: function () {
      log.debug("Entering onDemandLive().");
      log.debug("Leaving onDemandLive().");
      return demandOn();
    },
    get: function (k) {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return onDemand ? demandGet(k) : per().get(k);
    },
    // THE SAME, FOR A CALLER WHO MUST KNOW: a row the store could not read
    // THROWS here instead of answering absent, as a `strict` store's does.
    // For the one reader of a store to whom absent lets something in.
    getOrThrow: function (k) {
      log.debug("Entering getOrThrow().");
      log.debug("Leaving getOrThrow().");
      return onDemand ? demandGet(k, true) : per().get(k);
    },
    // WHAT THIS PROCESS HOLDS FOR A KEY, AND NEVER A READ OF THE STORE
    // (2026-10-22, #820): for a writer on a hot path that must not block on
    // a miss — `admin_stats.js`'s `noteTokenHolder()`, once per JWT — and
    // that writes blindly when nothing is held, leaving the store's
    // `mergeRow` to combine its row with the one already there. Held whole,
    // it is `get()`.
    // Hot path: every recorded JWT. No Entering/Leaving pair.
    peek: function (k) {
      return per().get(k);
    },
    set: function (k, v) {
      log.debug("Entering set().");
      const target = per();
      holdBefore(partitionId(currentId()), target, k);
      target.set(k, v);
      if (editedInPlace) {
        noteClean(v);
      }
      noteWrite(handle, k);
      if (absentPer) {
        absentPer().delete(k);
        unreadPer().delete(k);
      }
      if (keysResident && demandOn()) {
        const digest = digestOf(partitionId(currentId()), k);
        if (digest) {
          residentPer().add(digest);
        }
      }
      if (demandOn()) {
        demandTrim(partitionId(currentId()), target);
      }
      log.debug("Leaving set().");
      return facade;
    },
    has: function (k) {
      log.debug("Entering has().");
      if (keysResident && demandOn() && !per().has(k)) {
        // From the digests alone (see `keysResident`): a key with a write
        // not committed and not held is a delete not yet written.
        const realmId = partitionId(currentId());
        const digest = digestOf(realmId, k);
        if (digest && !onDemandReader.journalled(handleName, realmId, k)) {
          log.debug("Leaving has(). Resident.");
          return residentPer().has(digest);
        }
      }
      log.debug("Leaving has().");
      return onDemand ? demandGet(k) !== undefined : per().has(k);
    },
    delete: function (k) {
      log.debug("Entering delete().");
      const target = per();
      holdBefore(partitionId(currentId()), target, k);
      let gone = target.delete(k);
      if (unreadPer) {
        unreadPer().delete(k);
      }
      if (keysResident && demandOn()) {
        const digest = digestOf(partitionId(currentId()), k);
        gone = (!!digest && residentPer().delete(digest)) || gone;
      }
      // Reported whether or not the key was there. A delete of a key this
      // process never held may still have a ROW — restored from the store and
      // swept before anything read it — and reporting only the hits would
      // leave that row behind for ever.
      noteWrite(handle, k);
      log.debug("Leaving delete().");
      return gone;
    },
    clear: function () {
      log.debug("Entering clear().");
      // EVERY KEY NAMED, before the clear rather than after it: afterwards
      // there is nothing left to name, and a store that reported "cleared"
      // without saying what it held would need the flush to read a shadow this
      // design deliberately does not keep.
      if (handle) {
        const target = per();
        const realm = partitionId(currentId());
        target.forEach(function (v, k) {
          holdMinted(handle, realm, k, true, v);
          noteWrite(handle, k);
        });
      }
      log.debug("Leaving clear().");
      return per().clear();
    },
    forEach: function (fn, thisArg) {
      log.debug("Entering forEach().");
      log.debug("Leaving forEach().");
      return per().forEach(fn, thisArg);
    },
    keys: function () {
      log.debug("Entering keys().");
      log.debug("Leaving keys().");
      return per().keys();
    },
    values: function () {
      log.debug("Entering values().");
      log.debug("Leaving values().");
      return per().values();
    },
    entries: function () {
      log.debug("Entering entries().");
      log.debug("Leaving entries().");
      return per().entries();
    },
    get size() {
      log.debug("Entering size().");
      log.debug("Leaving size().");
      // Key-resident and live: every live row's digest is held, so the count
      // is the store's, not the cache's (see `keysResident` above).
      return keysResident && demandOn() ? residentPer().size : per().size;
    }
  };
  facade[Symbol.iterator] = function () { return per()[Symbol.iterator](); };
  log.debug("Leaving map().");
  return /** @type {any} */ (facade);
}

// An Array, per realm. A Proxy rather than a facade because an array is used by
// INDEX and by `length` as much as by method, and no list of delegated methods
// would cover `rows[0]`, `rows.length = 0` or a spread. The proxy target is a
// real array so that `Array.isArray()` — which several callers use — is true.
/**
 * Makes an Array partitioned by realm: a Proxy over the ambient realm's
 * array.
 *
 * @param options - optional; `persist` names the store to write down
 * @returns the proxied array
 */
function arr(options) {
  log.debug("Entering arr().");
  const per = keyed(function () { return []; });
  // A SEGMENTED ARRAY IS A DIFFERENT SET OF ACCESSORS — see segmentedArr().
  const segment = options && options.persist &&
                  Number(options.segment) > 0
    ? Math.floor(Number(options.segment)) : 0;
  if (segment) {
    log.debug("Leaving arr(). Segmented by " + segment + ".");
    return segmentedArr(options, per, segment);
  }
  // ONE ROW FOR THE WHOLE ARRAY, under the empty key. An array's key is its
  // POSITION, and a `splice` renumbers every row after it — so a row per index
  // would need the flush to work out which positions moved, which is the diff
  // this design exists to avoid. The arrays declared persisted — the audit ring
  // and the issued register were the first two — are read whole by everything
  // that reads them. (The audit ring is segmented since 2026-09-14; see
  // segmentedArr() below.)
  const handle = declareHandle(options, 'arr', {
    dump: function (realmId) {
      log.debug("Entering dump().");
      log.debug("Leaving dump().");
      return [{ key: '', value: per.of(partitionId(realmId)).slice() }];
    },
    read: function (realmId) {
      log.debug("Entering read().");
      log.debug("Leaving read().");
      return { present: true, value: per.of(partitionId(realmId)).slice() };
    },
    restore: function (realmId, key, value) {
      log.debug("Entering restore().");
      if (!acceptsRows(realmId)) {
        log.debug("Leaving restore(). The realm was removed here.");
        return;
      }
      const real = per.of(partitionId(realmId));
      real.length = 0;
      (Array.isArray(value) ? value : []).forEach(function (row) {
        real.push(row);
      });
      log.debug("Leaving restore().");
    },
    // An array's row is the whole array, so removing it is emptying it.
    remove: function (realmId) {
      log.debug("Entering remove().");
      per.of(partitionId(realmId)).length = 0;
      log.debug("Leaving remove().");
    }
  });
  log.debug("Leaving arr().");
  return new Proxy([], {
    get: function (target, prop, _receiver) {
      log.debug("Entering get().");
      const real = per();
      const v = Reflect.get(real, prop, real);
      if (typeof v !== 'function') {
        log.debug("Leaving get().");
        return v;
      }
      // ---------------------------------------------------------------
      // **THE ONE PLACE THIS PROXY DOES NOT SEE A WRITE, AND THE REASON
      // THIS BRANCH EXISTS.** A method is handed back BOUND TO THE REAL
      // ARRAY, so `rows.push(x)` mutates it without ever reaching the
      // `set` trap below. That is invisible and harmless while nothing
      // watches an array — and it is exactly how `common/audit.js`'s ring
      // is written, `push` on one end and `shift` on the other. A
      // persisted array that reported index assignments and not `push`
      // would persist nothing at all, and the damage would be visible one
      // restart later.
      //
      // So a DECLARED array wraps the mutating members, and only those:
      // the read-only ones stay the bare bound function they have always
      // been, because wrapping `map` or `slice` would cost every reader a
      // closure for nothing.
      // ---------------------------------------------------------------
      if (!handle || MUTATORS.indexOf(/** @type {string} */ (prop)) < 0) {
        log.debug("Leaving get().");
        return v.bind(real);
      }
      log.debug("Leaving get().");
      return function () {
        holdMinted(handle, partitionId(currentId()), null, true,
                   real.slice());
        const out = v.apply(real, arguments);
        // WHOLE-STORE, not per index. `splice` and `sort` move rows the
        // caller never names, and an array's KEY is its position — so any
        // mutation potentially renumbers every row after it. The flush
        // rewrites the list, which for a ring or a register read whole is
        // what it would have had to do anyway.
        noteWrite(handle, null);
        return out;
      };
    },
    set: function (target, prop, value) {
      log.debug("Entering set().");
      const real = per();
      holdMinted(handle, partitionId(currentId()), null, true, real.slice());
      real[prop] = value;
      noteWrite(handle, null);
      log.debug("Leaving set().");
      return true;
    },
    has: function (target, prop) {
      log.debug("Entering has().");
      log.debug("Leaving has().");
      return prop in per();
    },
    deleteProperty: function (target, prop) {
      log.debug("Entering deleteProperty().");
      const real = per();
      holdMinted(handle, partitionId(currentId()), null, true, real.slice());
      delete real[prop];
      noteWrite(handle, null);
      log.debug("Leaving deleteProperty().");
      return true;
    },
    ownKeys: function () {
      log.debug("Entering ownKeys().");
      log.debug("Leaving ownKeys().");
      return Reflect.ownKeys(per());
    },
    getOwnPropertyDescriptor: function (target, prop) {
      log.debug("Entering getOwnPropertyDescriptor().");
      const d = Object.getOwnPropertyDescriptor(per(), prop);
      log.debug("Leaving getOwnPropertyDescriptor().");
      // A proxy may not report a property as non-configurable when its target
      // has no such property, and the target here is a permanently empty array.
      // Marking every descriptor configurable is what keeps Object.keys() and
      // the spread operator legal over this.
      return d ? Object.assign({}, d, { configurable: true }) : undefined;
    },
    defineProperty: function (target, prop, desc) {
      log.debug("Entering defineProperty().");
      Object.defineProperty(per(), prop, desc);
      log.debug("Leaving defineProperty().");
      return true;
    }
  });
}

// ---------------------------------------------------------------------------
// A PERSISTED ARRAY IN SEGMENTS: `realms.arr({ persist, segment: N })`
// (2026-09-14, #46).
//
// **ONE ROW FOR THE WHOLE ARRAY WAS THE COST OF A CLUSTER.** The audit ring is
// 5,000 events, about 2.3 MB of JSON, and it moves on every request — so every
// flush sealed and wrote 2.3 MB, and every OTHER node read it back, opened it
// and parsed it to learn about one event. In `postgres` mode that was paid
// once per burst, behind the response. In active-active mode the cluster
// barrier holds a writing response until its commit, so it was paid per
// request, twice: measured on two nodes, a management-API create took 180ms
// against 2ms on one `postgres` node, and the audit ring was 3.3 MB of the
// 3.4 MB of minted rows those creates wrote.
//
// So a store that is APPENDED TO AT ONE END AND TRIMMED AT THE OTHER — which is
// what a ring is, and nothing else should declare this — can be stored as rows
// of N elements, keyed by ABSOLUTE position: the index an element would have
// if nothing had ever been removed from the front. Absolute positions do not
// renumber on a `shift`, which is exactly the property whole-array storage
// was chosen to avoid needing.
//
//   * `push` rewrites the one segment the new element lands in — at most N
//     elements, whatever the length of the array.
//   * `shift` WRITES NOTHING until a whole segment has left, and then deletes
//     that segment's row. Until then the stored head segment still carries the
//     elements already dropped here, so a copy restored or read from the store
//     can hold up to N-1 elements more than this process does. That is the
//     trade, and it is why this is for a CAPPED ring: its reader trims to the
//     cap (audit.js's merged()), and its own trim removes them locally.
//   * `pop` rewrites the last segment; every other mutation (`splice`, `sort`,
//     an index assignment, `length = 0`) renumbers positions, so every segment
//     the array covered before or after is rewritten — correct, and the whole
//     cost the one-row design always paid.
//
// A segment's value is `{ start, rows }` — its first element's absolute
// position and its elements — so the store can be put back in order without
// the key. What another process contributed under a segmented `merge: 'own'`
// handle is read back with `persistence_replication.remoteSegmentedRows()`.
// ---------------------------------------------------------------------------
function segmentedArr(options, per, size) {
  log.debug("Entering segmentedArr().");
  // Partition id -> absolute position of element 0.
  const bases = new Map();
  // Partition id -> key -> { start, rows }, for restore() only.
  const restored = new Map();
  onRemove(function (id) {
    bases.delete(id);
    restored.delete(id);
  });
  // And forgotten with a realm never defined here (#1938); the partition
  // itself is `keyed()`'s, which forgets it too.
  onForget(function (id) {
    bases.delete(id);
    restored.delete(id);
  });

  function baseOf(id) {
    log.debug("Entering baseOf().");
    log.debug("Leaving baseOf().");
    return bases.get(id) || 0;
  }

  // The keys of the segments absolute positions [from, to) fall in.
  function keysOver(from, to) {
    log.debug("Entering keysOver().");
    const out = [];
    if (to <= from) {
      log.debug("Leaving keysOver(). None.");
      return out;
    }
    for (let k = Math.floor(from / size); k <= Math.floor((to - 1) / size);
         k++) {
      out.push(String(k));
    }
    log.debug("Leaving keysOver().");
    return out;
  }

  function segmentOf(id, key) {
    log.debug("Entering segmentOf().");
    const real = per.of(id);
    const base = baseOf(id);
    const start = Number(key) * size;
    const lo = Math.max(start, base);
    const hi = Math.min(start + size, base + real.length);
    if (!/^\d+$/.test(String(key)) || lo >= hi) {
      log.debug("Leaving segmentOf(). Empty.");
      return null;
    }
    log.debug("Leaving segmentOf().");
    return { start: lo, rows: real.slice(lo - base, hi - base) };
  }

  const handle = declareHandle(options, 'arr', {
    dump: function (realmId) {
      log.debug("Entering dump().");
      const id = partitionId(realmId);
      const base = baseOf(id);
      const out = keysOver(base, base + per.of(id).length)
        .map(function (key) {
          return { key: key, value: segmentOf(id, key) };
        });
      log.debug("Leaving dump().");
      return out;
    },
    read: function (realmId, key) {
      log.debug("Entering read().");
      const value = segmentOf(partitionId(realmId), key);
      log.debug("Leaving read().");
      return value ? { present: true, value: value }
                   : { present: false };
    },
    // Only a row this process wrote in a life with the same origin reaches
    // here for a `merge: 'own'` store; another origin's is contributed. The
    // array is rebuilt from every segment restored so far, in position order.
    restore: function (realmId, key, value) {
      log.debug("Entering restore().");
      const id = partitionId(realmId);
      if (!acceptsRows(realmId)) {
        log.debug("Leaving restore(). The realm was removed here.");
        return;
      }
      if (!restored.has(id)) {
        restored.set(id, new Map());
      }
      const segments = restored.get(id);
      if (Array.isArray(value)) {
        // A whole-array row written before this store was segmented.
        segments.set(String(key), { start: 0, rows: value });
      } else if (value && Array.isArray(value.rows)) {
        segments.set(String(key), { start: Number(value.start) || 0,
                                    rows: value.rows });
      } else {
        segments.delete(String(key));
      }
      rebuild(id, segments);
      log.debug("Leaving restore().");
    },
    remove: function (realmId, key) {
      log.debug("Entering remove().");
      const id = partitionId(realmId);
      const segments = restored.get(id);
      if (segments && key !== undefined && key !== null && key !== '') {
        segments.delete(String(key));
        rebuild(id, segments);
      } else {
        per.of(id).length = 0;
        bases.delete(id);
      }
      log.debug("Leaving remove().");
    }
  });

  function rebuild(id, segments) {
    log.debug("Entering rebuild().");
    const ordered = Array.from(segments.values()).sort(function (a, b) {
      return a.start - b.start;
    });
    const real = per.of(id);
    real.length = 0;
    ordered.forEach(function (one) {
      one.rows.forEach(function (row) {
        real.push(row);
      });
    });
    bases.set(id, ordered.length ? ordered[0].start : 0);
    log.debug("Leaving rebuild().");
  }

  function journal(id, keys) {
    log.debug("Entering journal().");
    keys.forEach(function (key) {
      noteWrite(handle, key);
    });
    log.debug("Leaving journal().");
  }

  // Which segments a mutation moved, per the table in the header.
  function mutated(prop, id, before) {
    log.debug("Entering mutated().");
    const real = per.of(id);
    const base = baseOf(id);
    switch (prop) {
      case 'push':
        journal(id, keysOver(base + before, base + real.length));
        break;
      case 'shift':
        if (before > 0) {
          const next = base + 1;
          bases.set(id, next);
          if (next % size === 0) {
            journal(id, [String(next / size - 1)]);
          }
        }
        break;
      case 'pop':
        if (before > 0) {
          journal(id, keysOver(base + before - 1, base + before));
        }
        break;
      default:
        journal(id, keysOver(base, base + Math.max(before, real.length)));
        break;
    }
    log.debug("Leaving mutated().");
  }

  log.debug("Leaving segmentedArr().");
  return new Proxy([], {
    get: function (target, prop) {
      log.debug("Entering get().");
      const real = per();
      const v = Reflect.get(real, prop, real);
      if (typeof v !== 'function') {
        log.debug("Leaving get().");
        return v;
      }
      if (!handle || MUTATORS.indexOf(/** @type {string} */ (prop)) < 0) {
        log.debug("Leaving get().");
        return v.bind(real);
      }
      log.debug("Leaving get().");
      // See arr()'s `get` trap: a bound mutator never reaches `set`.
      return function () {
        const id = currentId();
        const before = per.of(id).length;
        const out = v.apply(per.of(id), arguments);
        mutated(prop, id, before);
        return out;
      };
    },
    set: function (target, prop, value) {
      log.debug("Entering set().");
      const id = currentId();
      const before = per.of(id).length;
      per.of(id)[prop] = value;
      mutated('set', id, before);
      log.debug("Leaving set().");
      return true;
    },
    has: function (target, prop) {
      log.debug("Entering has().");
      log.debug("Leaving has().");
      return prop in per();
    },
    deleteProperty: function (target, prop) {
      log.debug("Entering deleteProperty().");
      const id = currentId();
      const before = per.of(id).length;
      delete per.of(id)[prop];
      mutated('delete', id, before);
      log.debug("Leaving deleteProperty().");
      return true;
    },
    ownKeys: function () {
      log.debug("Entering ownKeys().");
      log.debug("Leaving ownKeys().");
      return Reflect.ownKeys(per());
    },
    getOwnPropertyDescriptor: function (target, prop) {
      log.debug("Entering getOwnPropertyDescriptor().");
      const d = Object.getOwnPropertyDescriptor(per(), prop);
      log.debug("Leaving getOwnPropertyDescriptor().");
      return d ? Object.assign({}, d, { configurable: true }) : undefined;
    },
    defineProperty: function (target, prop, desc) {
      log.debug("Entering defineProperty().");
      Object.defineProperty(per(), prop, desc);
      log.debug("Leaving defineProperty().");
      return true;
    }
  });
}

// A plain object, per realm. Same Proxy for the same reason: these are used as
// dictionaries with computed keys, `delete` and `Object.keys()`. `factory` is
// optional and is what makes this usable for SCALARS as well as dictionaries: a
// module with `let seq = 0` beside a realm-partitioned array has a counter that
// counts every realm's rows and a list holding one realm's, and the two
// disagree on the page that shows them both. Declaring `realms.obj(() => ({
// seq: 0 }))` and spelling the reads `nums.seq` moves the counter into the
// partition with the thing it counts — `nums.seq++` works through the proxy
// exactly as it did through the binding.
//
// The JSDoc is for the type checker (#50): the proxy answers with the shape
// the factory builds, so a reader of `nums.seq` is checked against it.
/**
 * Makes a plain object partitioned by realm: a Proxy over the ambient
 * realm's object, built by `factory`.
 *
 * @template T
 * @param {(realm?: any) => T} [factory]
 * @param {any} [options]
 * @returns {T}
 */
function obj(factory, options) {
  log.debug("Entering obj().");
  const per = keyed(factory || function () { return {}; });
  // ONE ROW FOR THE WHOLE OBJECT, under the empty key, for the array's reason
  // read the other way: these are counters and claim sets, one small object
  // per realm, so the row IS the object and a row per field would be a table
  // of scalars nobody wants to read.
  const handle = declareHandle(options, 'obj', {
    dump: function (realmId) {
      log.debug("Entering dump().");
      log.debug("Leaving dump().");
      return [{ key: '',
                value: Object.assign({}, per.of(partitionId(realmId))) }];
    },
    read: function (realmId) {
      log.debug("Entering read().");
      log.debug("Leaving read().");
      return { present: true,
               value: Object.assign({}, per.of(partitionId(realmId))) };
    },
    // MERGED rather than replaced. The factory has already built this realm's
    // object with every field the current build expects; assigning over it
    // keeps a field added since the row was written at its default instead of
    // making it `undefined`, which is what a wholesale replacement would do
    // and what would then arrive as NaN out of `nums.seq++`.
    restore: function (realmId, key, value) {
      log.debug("Entering restore().");
      if (!acceptsRows(realmId)) {
        log.debug("Leaving restore(). The realm was removed here.");
        return;
      }
      Object.assign(per.of(partitionId(realmId)), value || {});
      log.debug("Leaving restore().");
    },
    // BACK TO WHAT THE FACTORY BUILDS rather than to an empty object: these
    // are counter sets and claim sets whose fields are read unconditionally,
    // and `nums.seq++` on a `{}` is NaN for ever after.
    remove: function (realmId) {
      log.debug("Entering remove().");
      const id = partitionId(realmId);
      const real = per.of(id);
      Object.keys(real).forEach(function (k) { delete real[k]; });
      Object.assign(real, (factory ? factory(get(id) || DEFAULT_REALM) : {}));
      log.debug("Leaving remove().");
    }
  });
  log.debug("Leaving obj().");
  return /** @type {T} */ (new Proxy({}, {
    get: function (target, prop) {
      log.debug("Entering get().");
      const real = per();
      const v = real[prop];
      log.debug("Leaving get().");
      return typeof v === 'function' ? v.bind(real) : v;
    },
    set: function (target, prop, value) {
      log.debug("Entering set().");
      const real = per();
      // The row is the whole object. The image is what this write replaces,
      // and restore() MERGES, so the undo removes first (#2454).
      holdMinted(handle, partitionId(currentId()), null, true,
                 Object.assign({}, real));
      real[prop] = value;
      // WHOLE-STORE, like the array above but for a different reason: these
      // are counters and claim sets — one small object per realm — so the row
      // IS the object and naming a field would mean a row per field.
      noteWrite(handle, null);
      log.debug("Leaving set().");
      return true;
    },
    has: function (target, prop) {
      log.debug("Entering has().");
      log.debug("Leaving has().");
      return prop in per();
    },
    deleteProperty: function (target, prop) {
      log.debug("Entering deleteProperty().");
      const real = per();
      holdMinted(handle, partitionId(currentId()), null, true,
                 Object.assign({}, real));
      delete real[prop];
      noteWrite(handle, null);
      log.debug("Leaving deleteProperty().");
      return true;
    },
    ownKeys: function () {
      log.debug("Entering ownKeys().");
      log.debug("Leaving ownKeys().");
      return Reflect.ownKeys(per());
    },
    getOwnPropertyDescriptor: function (target, prop) {
      log.debug("Entering getOwnPropertyDescriptor().");
      const d = Object.getOwnPropertyDescriptor(per(), prop);
      log.debug("Leaving getOwnPropertyDescriptor().");
      return d ? Object.assign({}, d, { configurable: true }) : undefined;
    },
    defineProperty: function (target, prop, desc) {
      log.debug("Entering defineProperty().");
      Object.defineProperty(per(), prop, desc);
      log.debug("Leaving defineProperty().");
      return true;
    }
  }));
}

// ---------------------------------------------------------------------------
// A STORE THAT IS DELIBERATELY NOT PER REALM, DECLARED IN THE FILE ABOUT
// REALMS — which needs its argument made rather than assumed.
//
// The rate limiter's buckets and the LDAP cluster connection mirror are shared
// across every realm, because what they hold is about a SOCKET or an ADDRESS
// rather than about a realm. Kerberos was on this list until 2026-09-15 — its
// three stores are per realm now that each trust realm has a KDC of its own —
// and SPIFFE's sockets left it on 2026-09-12. They are still MINTED state, so
// product mode has to write them down, and they need somewhere to be
// declared.
//
// A shared store is declared HERE, and not in `persistence_minted.js`, for one
// reason:
// `declaredHandles` above is the ONE list of persistable stores, and
// `tests/realm_isolation.js` reads it to check that a store which ought to be
// per realm has not quietly been left process-wide. A second list somewhere
// else would be exactly the thing that test exists to catch, hidden from the
// test that catches it. So a shared store says so, in the same place, in one
// word: `realms.sharedMap({ persist: 'security.rateLimitBuckets',
// scope: 'shared' })`.
//
// It is a plain `Map` with no partitioning at all — every member is the real
// Map's, and only the three mutators are wrapped — so a caller cannot tell it
// from the `new Map()` it replaces.
//
// ---------------------------------------------------------------------------
// `reconcile`: WHAT A STORED ROW MAY CHANGE IN A STORE PARTLY BUILT FROM CODE
// (2026-09-12).
//
// `restore` and `remove` below are the two accessors BOTH doors a stored row
// comes in through reach — `persistence_minted.js`'s startup `restore()` and
// its replication applier `applyLocally()` — so a rule stated here is obeyed by
// a restart and by another process alike, and cannot be forgotten by a third
// door, because there is no third accessor.
//
// Until this date both accessors wrote whatever they were handed. That is right
// for a store whose every row was MINTED (a session, a replay entry), and wrong
// for `krb5.principals`, whose configured rows are BUILT FROM SETTINGS at
// require time and only then written down: a restore put back the password,
// salt, etypes and kvno the row had when it was written, silently overriding a
// changed `krb5.servicePassword` for as long as that row lived in the store —
// and resurrected a fixture account with a published password into a process
// whose settings no longer create it. So a store may pass
//
//     reconcile: { restore(key, incoming, held) -> value | undefined,
//                  remove(key, held) -> boolean }
//
// and the accessor asks it first. `restore` answers the value to HOLD, which
// may be `held` itself with fields copied onto it, or `undefined` meaning
// "hold nothing new" — what was held stays and nothing replaces it. `remove`
// answers false to refuse. Either missing means the old behaviour for that
// half.
//
// **A RECONCILER THAT THROWS APPLIES NOTHING**, which is fail-closed on
// purpose: the rule exists because some incoming rows must not be believed, and
// a rule that could not be evaluated has not said this one may be. The row
// stays in the store and the next write of that key through a process that CAN
// evaluate it replaces it. Logged, with a code, because it is a defect in the
// reconciler rather than anything about the row.
//
// **ONE CALLER TODAY, AND SINCE 2026-09-15 IT IS A PER-REALM STORE.**
// `kerberos/krb5_principals.js` was on `sharedMap()` while the KDC was the
// process's; when each trust realm got a principal database of its own it moved
// to `realms.map()`, which is what this paragraph said would "add the same two
// lines to its accessors". Both shapes now call the two functions below, so the
// rule is written once. A per-realm reconciler is also told WHICH realm's
// partition the row is for — a store built from settings is built from that
// realm's settings — as a fourth argument (`restore`) and a third (`remove`);
// a shared store passes the empty string.
// ---------------------------------------------------------------------------
function reconciledRestore(handleName, reconcile, target, k, v, realmId) {
  log.debug("Entering reconciledRestore().");
  if (typeof reconcile.restore !== 'function') {
    target.set(k, v);
    log.debug("Leaving reconciledRestore(). No reconciler.");
    return;
  }
  let admitted;
  try {
    admitted = reconcile.restore(k, v, target.get(k), realmId, target);
  } catch (e) {
    log.error(errorCodes.tag('STS-CORE-0042') +
              'realms: "' + handleName + '" could not reconcile a stored ' +
              'row under "' + k + '", so it was NOT applied and what ' +
              'this process held is unchanged: ' + e.message);
    log.debug("Leaving reconciledRestore(). The reconciler threw.");
    return;
  }
  if (admitted !== undefined) {
    target.set(k, admitted);
  }
  log.debug("Leaving reconciledRestore().");
}

function reconciledRemove(handleName, reconcile, target, k, realmId) {
  log.debug("Entering reconciledRemove().");
  if (typeof reconcile.remove !== 'function') {
    target.delete(k);
    log.debug("Leaving reconciledRemove(). No reconciler.");
    return;
  }
  let allowed = false;
  try {
    allowed = reconcile.remove(k, target.get(k), realmId) !== false;
  } catch (e) {
    log.error(errorCodes.tag('STS-CORE-0042') +
              'realms: "' + handleName + '" could not reconcile a stored ' +
              'removal of "' + k + '", so it was NOT applied and what ' +
              'this process held is unchanged: ' + e.message);
    log.debug("Leaving reconciledRemove(). The reconciler threw.");
    return;
  }
  if (allowed) {
    target.delete(k);
  }
  log.debug("Leaving reconciledRemove().");
}

/**
 * Makes a Map shared by every realm, declared so that it can be persisted.
 *
 * A plain Map to its callers; only the mutators are wrapped.
 * @param options - optional; `persist` names the store, and `reconcile`
 *   limits what a stored row may change
 * @returns the Map
 */
function sharedMap(options) {
  log.debug("Entering sharedMap().");
  const real = new Map();
  const declared = Object.assign({}, options || {}, { scope: 'shared' });
  const reconcile = (options && options.reconcile) || {};
  const handleName = String((options && options.persist) || '(undeclared)');
  const handle = declareHandle(declared, 'shared-map', {
    dump: function () {
      log.debug("Entering dump().");
      const out = [];
      real.forEach(function (v, k) { out.push({ key: k, value: v }); });
      log.debug("Leaving dump().");
      return out;
    },
    read: function (realmId, k) {
      log.debug("Entering read().");
      log.debug("Leaving read().");
      return real.has(k) ? { present: true, value: real.get(k) }
                         : { present: false };
    },
    restore: function (realmId, k, v) {
      log.debug("Entering restore().");
      reconciledRestore(handleName, reconcile, real, k, v, '');
      log.debug("Leaving restore().");
    },
    remove: function (realmId, k) {
      log.debug("Entering remove().");
      reconciledRemove(handleName, reconcile, real, k, '');
      log.debug("Leaving remove().");
    }
  });
  // The realm reported is always the empty string, whatever realm the write
  // happened in: a shared store has ONE row set, and journalling a write under
  // the ambient realm would file the same key under whichever realm happened
  // to be current — so a restore would find it under a realm that may not
  // exist by then.
  function note(k) {
    log.debug("Entering note().");
    if (handle && persistObserver) {
      try {
        persistObserver(handle, '', k === undefined ? null : k);
      } catch (e) {
        log.error(errorCodes.tag('STS-CORE-0023') +
                  'realms: "' + handle + '" could not report a write: ' +
                  e.message);
      }
    }
    log.debug("Leaving note().");
  }
  const facade = {
    get: function (k) {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return real.get(k);
    },
    set: function (k, v) {
      log.debug("Entering set().");
      // A shared store's realm is always the empty string: the journal
      // files the key once, whatever realm the write happened in.
      holdMinted(handle, '', k, real.has(k), real.get(k));
      real.set(k, v);
      note(k);
      log.debug("Leaving set().");
      return facade;
    },
    has: function (k) {
      log.debug("Entering has().");
      log.debug("Leaving has().");
      return real.has(k);
    },
    delete: function (k) {
      log.debug("Entering delete().");
      holdMinted(handle, '', k, real.has(k), real.get(k));
      const gone = real.delete(k);
      note(k);
      log.debug("Leaving delete().");
      return gone;
    },
    clear: function () {
      log.debug("Entering clear().");
      real.forEach(function (v, k) {
        holdMinted(handle, '', k, true, v);
        note(k);
      });
      log.debug("Leaving clear().");
      return real.clear();
    },
    forEach: function (fn, thisArg) {
      log.debug("Entering forEach().");
      log.debug("Leaving forEach().");
      return real.forEach(fn, thisArg);
    },
    keys: function () {
      log.debug("Entering keys().");
      log.debug("Leaving keys().");
      return real.keys();
    },
    values: function () {
      log.debug("Entering values().");
      log.debug("Leaving values().");
      return real.values();
    },
    entries: function () {
      log.debug("Entering entries().");
      log.debug("Leaving entries().");
      return real.entries();
    },
    get size() {
      log.debug("Entering size().");
      log.debug("Leaving size().");
      return real.size;
    }
  };
  facade[Symbol.iterator] = function () { return real[Symbol.iterator](); };
  log.debug("Leaving sharedMap().");
  return facade;
}

// ---------------------------------------------------------------------------
// WHAT CONFIG.JS ASKS THIS FILE.
//
// The inverted hook promised at the top. `config.value()` needs the current
// realm's overrides and cannot require this module to get them — this one
// requires that one — so it offers a slot and this fills it. It is rule 3e's
// shape and it passes rule 3e's test in the one direction that matters: a
// require here would close a cycle.
//
// It answers the REALM RECORD rather than its overrides, and null when there is
// no realm context, when realms are off or when the ambient realm is the
// default one. The record rather than the object because config.js WRITES
// through this too — `setOverride()` in a realm sets the realm's value, which
// is what makes /admin/config, /admin/token-lifetimes and POST
// /admin-api/config/set realm-aware without one of them being edited — and a
// write wants to name the realm in its log line.
//
// A CANDIDATE is answered even before any realm exists (#171): the record
// `modeWriteProblems()` builds for a realm that is being created, so that the
// mode its overrides name is the mode its other overrides are judged in. The
// first realm a service creates is created while `active()` is still false,
// and without this that one realm's `global.mode` was not seen.
// ---------------------------------------------------------------------------
/**
 * Returns the realm whose overrides `config.value()` consults; the slot
 * `config.js` offers.
 *
 * @returns the ambient realm record, or null in the default realm, outside
 *   any, or when realms are off (a creation candidate excepted)
 */
function realmContext() {
  log.debug("Entering realmContext().");
  const realm = als.getStore();
  if (!realm || realm.id === DEFAULT_ID ||
      (!active() && !(realm.candidate && config.value('realms.enabled')))) {
    log.debug("Leaving realmContext().");
    return null;
  }
  log.debug("Leaving realmContext().");
  return realm;
}

config.setRealmContext(realmContext);

// ---------------------------------------------------------------------------
// WHICH FAMILIES ARE REALM-AWARE, AND HOW.
//
// An index rather than a claim: `/admin/realms` and `GET /realms` both render
// this, so the answer to "does Kerberos know about realms?" is something this
// service tells you rather than something a reader works out from four
// directory CLAUDE.md files.
//
// `by` is the DISCRIMINATOR — what actually tells one realm's traffic from
// another's on that surface. It is the path for everything that is HTTP, and
// something else for each socket family (a DN for LDAP, the Kerberos realm
// name, a SPIFFE socket's address), because a socket has no path to put a
// segment in — and for the certificate authority, whose addresses go inside
// certificates, a scope segment in the path rather than the realm prefix.
//
// A PROTOCOL FAMILY OWES A ROW HERE, AND IT IS ENFORCED. `cards` names the
// cards of `sts_metadata.ts`'s PROTOCOLS a row answers for, and
// `tests/realm_support.js` fails unless every card is named by exactly one row
// and every name is a card — so a family added there without a row here, or a
// card renamed, fails the in-process suite. A row with `cards: []` is about
// something that is not a protocol family (the console, the audit log, the
// store) and is allowed to be. GNAP, Shared Signals, XACML, federation, the
// certificate authority, ACME/EST/SCEP, the portal, logout, the debugger and
// the store were all missing until 2026-09-18, with nothing to say so, which
// left a table that called itself the whole list short by ten.
// ---------------------------------------------------------------------------
/**
 * Describes which protocol families are realm-aware and what tells one
 * realm's traffic from another's on each.
 *
 * @returns the rows `/admin/realms` and `GET /realms` render
 */
function realmSupport() {
  log.debug("Entering realmSupport().");
  log.debug("Leaving realmSupport().");
  return [
    { family: 'OAuth 2.0 / OIDC', state: 'full', by: 'path',
      cards: ['OAuth2 / OIDC'],
      note: 'Its own issuer, signing key, authorization codes, access and ' +
            'refresh tokens, refresh families, DPoP replay and nonce state, ' +
            'client-assertion replay state and named authorization servers. ' +
            'The CLIENT REGISTRATIONS are per realm as of 2026-08-25, ' +
            'because the directory is: a client registered under one realm ' +
            'lives in that realm\'s ou=applications and is unknown to every ' +
            'other. This line said the opposite until then. RFC 9700 MODE IS ' +
            'PER REALM TOO — `oauth2.rfc9700`, and `oauth2.oauth21` which ' +
            'implies it, are restart-only for the process and settable on a ' +
            'realm, because a realm binds no socket — so one process can ' +
            'answer ' +
            'permissively at /oauth2/authorize and enforce the BCP at a ' +
            'realm\'s. What a realm cannot bring with it is a SCHEME: the ' +
            'main port is https or it is not, for every realm at once, and ' +
            'GET /oauth2/rfc9700 reports which.' },
    { family: 'Authentication service', state: 'full', by: 'path',
      cards: ['WebAuthn / CTAP', 'One-time passwords (TOTP)', 'Yubico OTP',
              'Recovery codes', 'Email codes and links',
              'Device Bound Session Credentials'],
      note: 'Its own sessions and second factors — WebAuthn credentials, ' +
            'TOTP secrets and recovery codes — so signing in to one ' +
            'realm signs you in to that realm only. That is the point of a ' +
            'realm rather than a limitation of one. Who you may sign in AS ' +
            'is shared only in the sense that this service checks no ' +
            'password anywhere — the PERSON is an entry in the realm\'s own ' +
            'directory. The admin console is the ONE reader that crosses ' +
            'this line: it signs a person in through the realm it is ' +
            'reached in, and keeps its OWN session in the DEFAULT realm, ' +
            'so that one console session can be found from every realm. The ' +
            'row below says whom that session may administer.' },
    { family: 'SAML 2.0 / SAML 1.1', state: 'full', by: 'path',
      cards: ['SAML 2.0', 'SAML 1.1'],
      note: 'Its own entityID and providerID (seeded distinct when the realm ' +
            'is created), its own signing key, request state, artifacts and ' +
            'per-service-provider metadata — whose URL therefore carries the ' +
            'realm as well as the SP digest. The SERVICE PROVIDER ENTRIES ' +
            'are per realm, for the reason the OAuth clients are: they are ' +
            'applications in the realm\'s own directory.' },
    { family: 'OpenPGP and the Web Key Directory', state: 'full',
      by: 'path',
      cards: ['OpenPGP'],
      note: 'A person\'s OpenPGP key is on their entry in the realm\'s own ' +
            'directory, its registration challenge is the realm\'s, and ' +
            'the Web Key Directory answers for the realm\'s own mail ' +
            'domains (openpgp.wkdDomains, or its DNS domain) with keys of ' +
            'its own people. A WKD client knows a domain and never a realm ' +
            'path, so a request with no realm segment is answered by the ' +
            'realm that serves its domain, the default realm first.' },
    { family: 'WS-Trust', state: 'full', by: 'path',
      cards: ['WS-Trust'],
      note: 'Its own token issuer and signing key.' },
    { family: 'WS-Federation', state: 'full', by: 'path',
      cards: ['WS-Federation'],
      note: 'Its own entityID and signing key. Single sign-on with OAuth is ' +
            'preserved WITHIN a realm and does not cross realms, because the ' +
            'session it leans on does not.' },
    { family: 'OpenID4VCI / OpenID4VP / DID', state: 'full', by: 'path',
      cards: ['Verifiable Credentials (OID4VCI / OID4VP)'],
      note: 'Its own credential offers, pre-authorized codes, deferred ' +
            'transactions, issuance nonces and presentation transactions — ' +
            'and its own answer to what a credential asserts and what the ' +
            'verifier asks for. The did:web identifier carries the realm ' +
            'segment, which is what keeps two realms\' DID documents apart.' },
    { family: 'GNAP', state: 'full', by: 'path',
      cards: ['GNAP'],
      note: 'An authorization server per realm (RFC 9635), with its own ' +
            'grants, continuations, interactions, user codes, tokens, ' +
            'management handles, key-proof replay state and resource ' +
            'server connections (RFC 9767) — twelve stores, each per realm ' +
            'and removed with it. A GNAP client is an application in the ' +
            'realm\'s own directory, and `gnap.enabled` is a realm\'s ' +
            'setting, so one realm can answer at /gnap while another ' +
            'refuses.' },
    { family: 'Shared Signals (SSF, CAEP, RISC)', state: 'full', by: 'path',
      cards: ['Shared Signals'],
      note: 'Its own transmitter: streams, their subjects, their queues and ' +
            'dead letters, and CAEP\'s session and RISC\'s account registers ' +
            'are per realm. An event is emitted in the realm it happened ' +
            'in, and this service\'s own console and portal are seeded as ' +
            'receivers in every realm, so each hears only its own realm.' },
    { family: 'XACML 3.0 / ALFA', state: 'full', by: 'path',
      cards: ['XACML'],
      note: 'Its own policy repository (ou=policies) and remote PEP register ' +
            '(ou=peps), both in the realm\'s directory. A new realm\'s ' +
            'repository starts EMPTY and never falls back to the default ' +
            'realm\'s, which would couple two realms: the two policies this ' +
            'service decides its own issuance and access with are built in ' +
            'and CALLED, so they decide in every realm, and a repository ' +
            'entry in a realm overrides them there only. A remote PEP ' +
            'belongs ' +
            'to the realm it is registered in, and its HTTPS listener ' +
            'certificate is issued by that realm\'s pep-tls Issuing CA.' },
    { family: 'A2A Agent Cards', state: 'full', by: 'path',
      cards: ['A2A Agent Cards'],
      note: 'A card is on its agent\'s entry in the realm\'s own directory, ' +
            'signed with the realm\'s own key for cards, and names the ' +
            'realm\'s own authorization server. The registry takes the ' +
            'realm\'s own access tokens, and every a2a.* setting is the ' +
            'realm\'s.' },
    { family: 'AuthZEN', state: 'full', by: 'path',
      cards: ['AuthZEN'],
      note: 'The realm is AuthZEN\'s tenant: a caller is looked up in the ' +
            'realm\'s own directory, so another realm\'s caller is ' +
            'nobody here, and a question is decided against the realm\'s ' +
            'own root policy. The attribute catalogue is the realm\'s ' +
            'sts-authzen-api object, and every authzen.* setting is the ' +
            'realm\'s.' },
    { family: 'UMA 2.0', state: 'full', by: 'path',
      cards: ['UMA 2.0'],
      note: 'The realm is UMA\'s tenant: its resource servers are the ' +
            'realm\'s applications declared for uma, its protection API ' +
            'token is the realm\'s own access token, its six stores — ' +
            'the registered resources, the owners\' documents, the ' +
            'tickets, PCTs, RPTs and pending approvals — are the realm\'s, ' +
            'its realm-layer policy is the realm\'s uma-authorization ' +
            'entry or the built-in template, and every uma.* setting is ' +
            'the realm\'s.' },
    { family: 'Federation', state: 'full', by: 'path',
      cards: ['Federation'],
      note: 'Its own relationships — ou=federations is in the realm\'s ' +
            'directory — and its own in-flight sign-ins, capped per realm ' +
            'so that one realm\'s flood cannot evict another\'s. A flow ' +
            'begun in one realm cannot finish at another realm\'s ' +
            '/federation/acs/{id}: the assertion is verified against the ' +
            'certificate of a relationship in the realm it arrives in.' },
    { family: 'User portal', state: 'full', by: 'path',
      cards: ['User portal'],
      note: 'A person\'s own account in the realm they are in: the portal ' +
            'signs in through the realm\'s own authorization server as a ' +
            'client seeded in every realm, and every page reads and writes ' +
            'the person\'s entry in that realm\'s directory, held to that ' +
            'realm\'s password policy.' },
    { family: 'Reporting', state: 'full', by: 'path',
      cards: ['Reporting'],
      note: 'The application and its API are reached under the realm ' +
            'path. Definitions and jobs stay in that realm\'s maps, and a ' +
            'share is a group in that realm\'s directory.' },
    { family: 'Global logout', state: 'full', by: 'path',
      cards: [],
      note: 'It holds no state of its own: /logout, /admin/logout and ' +
            '/admin/sessions read the stores of the realm they are reached ' +
            'in, so a sign-out ends that realm\'s session and what rides on ' +
            'it, and nothing in another realm.' },
    { family: 'Statistics and the audit log', state: 'full', by: 'path',
      cards: [],
      note: 'Each realm counts and records what happened under its own ' +
            'prefix. The audit sequence numbers are per realm too, so one ' +
            'realm\'s rows are contiguous.' },
    { family: 'SCIM 2.0', state: 'full', by: 'path',
      cards: ['SCIM'],
      note: 'The endpoints AND the store. A user created through one ' +
            'realm\'s /scim/v2 is an entry in that realm\'s ou=users and ' +
            'exists nowhere else — this row read `partial` and said the ' +
            'opposite until 2026-08-25, when the directory became per realm. ' +
            'SCIM still makes no decision of its own about it: it provisions ' +
            'into the directory, and the directory is the thing that is ' +
            'partitioned.' },
    { family: 'Admin console and management API', state: 'partial', by: 'path',
      cards: [],
      note: 'Every page and every operation is per realm — /admin/config ' +
            'READS and WRITES the realm it is reached in, and /admin/users ' +
            'lists the realm\'s own people. The ADMIN ROLES are held TWICE, ' +
            'deliberately, since 2026-09-14 (#32): the DEFAULT realm\'s ' +
            'cn=admin-read, cn=admin-write and cn=security-admin are the ' +
            'SERVICE roster and ' +
            'administer every realm, and each other realm has the same three ' +
            'groups in its own ou=groups, seeded with an `admin` account, ' +
            'whose members administer THAT realm only — every page and ' +
            'operation about the whole process (the store, the database, ' +
            'the secret store, the listeners, the debugger, the explorer), ' +
            'creating or removing a realm, replacing the service Root, and ' +
            'the per-process settings are refused to them. A realm\'s own ' +
            'roster therefore grants nothing outside the realm, which is ' +
            'what made it safe to add. The console signs a person in through ' +
            'the realm it is reached in, and the plain /admin and /portal ' +
            'ask which realm first when realms are defined. /admin-api takes ' +
            'the default realm\'s token everywhere and a realm\'s own ' +
            'sts-api-client token in that realm only.' },
    { family: 'LDAP (389 / 636)', state: 'full', by: 'dn',
      cards: ['LDAP'],
      note: 'A DIRECTORY PER REALM behind one socket — a separate store, not ' +
            'a subtree of a shared one, since 2026-08-25. The DN layout is ' +
            'what a client sees: EACH REALM IS A TREE OF ITS OWN, rooted at ' +
            'the RFC 2247 mapping of the realm\'s DOMAIN (since ' +
            '2026-09-18) — the default realm at global.domain\'s ' +
            '(dc=example,dc=com), a realm whose domain is iyasec.io at ' +
            'dc=iyasec,dc=io, and one created without a domain at ' +
            '<id>.<global.domain>, which is the dc=<id> beneath the default ' +
            'realm\'s base that every realm had before. A domain inside ' +
            'another realm\'s is allowed and is a separate naming context. ' +
            'So ou=users, ou=groups, ou=applications, ou=federations and ' +
            'the two SPIFFE containers exist once per realm and share ' +
            'nothing — this row read `none` and said every realm saw the ' +
            'same people until 2026-08-25. The realm is in the DN and not in ' +
            'a partitioned store BECAUSE the socket has no path to put a ' +
            'segment in: an ldapsearch arrives with a base DN and nothing ' +
            'else, so `-b dc=acme,dc=example,dc=com` is the only way a ' +
            'client could ever name a realm, and it works. EVERY OPERATION ' +
            'IS ANSWERED FROM THE STORE THE DN NAMES, since 2026-08-25 and ' +
            'at rcbj\'s request — this line said a subtree search from the ' +
            'naming context returns every realm\'s entries, on the argument ' +
            'that a naming context IS the whole tree. It left port 389 as ' +
            'the one door through which a realm could see another realm\'s ' +
            'people, groups and applications, while the console, /scim/v2 ' +
            'and the group claim showed each realm only its own. So `-b ' +
            'dc=example,dc=com` is the default realm\'s directory, `-b ' +
            'dc=acme,dc=example,dc=com` is acme\'s, and the root DSE ' +
            'publishes one namingContexts value per realm so that a client ' +
            'can discover them. An add, modify, delete, compare or ' +
            'base-scope search is answered in the realm its DN names, ' +
            'because spelling the DN out is how a client names a realm on a ' +
            'socket with nowhere else to put one; a modifyDN that would ' +
            'cross a realm is refused with LDAP_AFFECTS_MULTIPLE_DSAS (71), ' +
            'two realms here being two directories.' },
    { family: 'Kerberos v5', state: 'full', by: 'name',
      cards: ['Kerberos', 'SPNEGO'],
      note: 'A KDC per trust realm on the SHARED port 88, told apart by the ' +
            'Kerberos realm name inside every request — the discriminator ' +
            'the protocol already carries. A realm is created with ' +
            'krb5.enabled OFF; set a krb5.realm of its own (no two realms ' +
            'may answer to one name) and turn it on, and that realm builds a ' +
            'principal database, long-term keys and a krbtgt of its own, ' +
            'from its own settings. Its people are the people in its own ' +
            'directory subtree. Raw UDP/TCP 88 and a bare /KdcProxy route by ' +
            'the name; a realm\'s own /realm/<id>/KdcProxy is pinned to that ' +
            'realm and refuses another realm\'s name with ' +
            'KDC_ERR_WRONG_REALM. What is still the PROCESS\'s: the two ' +
            'sockets. A Kerberos trust is a record in the realm\'s own ' +
            'directory (ou=kerberosTrusts), so two trust realms may trust ' +
            'each other\'s Kerberos through a record on each side. Before ' +
            '2026-09-15 there was one KDC, one principal database and one ' +
            'realm name for the whole process. SPNEGO carries the same ' +
            'tickets over HTTP, so its routes answer under each realm\'s ' +
            'path prefix like any other.' },
    { family: 'Certificate authority (CRL, OCSP)', state: 'partial',
      by: 'scope in the path',
      cards: ['PKI'],
      note: 'ONE ROOT FOR THE SERVICE, AN INTERMEDIATE PER REALM, and an ' +
            'Issuing CA per use case beneath each Intermediate, so a ' +
            'certificate one realm issued does not chain to another ' +
            'realm\'s Intermediate. What is shared is the Root, which no ' +
            'realm owns. The CRLs, OCSP responders and chains are named by ' +
            'a {scope} segment in /pki/... rather than by the realm prefix, ' +
            'because those addresses go INSIDE certificates and are fetched ' +
            'by clients that know nothing of this service\'s realms — and ' +
            'the Root belongs to no realm, so it could not be spelled with ' +
            'one.' },
    { family: 'Certificate enrollment (ACME, EST, SCEP)', state: 'full',
      by: 'path',
      cards: ['ACME', 'EST', 'SCEP'],
      note: 'Each of the three has an Issuing CA of its own under each ' +
            'realm\'s Intermediate, and stores of its own per realm — ' +
            'ACME\'s accounts, orders, authorizations and nonces (a nonce ' +
            'is a MAC over the realm, so one realm\'s is refused by ' +
            'another), SCEP\'s RA certificate and transactions. Who may ' +
            'have a certificate is decided against the realm\'s own ' +
            'directory: an ACME External Account Binding key, an EST ' +
            'credential and a SCEP challenge are each bound to an entry in ' +
            'one realm, and a certificate another realm issued fails the ' +
            'Intermediate check. EST is reached by the path prefix OR by ' +
            'naming the realm in the EST label position, ' +
            '/.well-known/est/<realm>/..., because an EST client cannot ' +
            'put a path in front of a well-known URI (#251). What is ' +
            'shared is EST\'s per-address rate limit, which is keyed by ' +
            'the client address and not the realm.' },
    { family: 'OpenID Federation', state: 'full', by: 'path',
      cards: ['OpenID Federation'],
      note: 'Each realm is a federation entity of its own: its Entity ' +
            'Identifier is its issuer, its Federation Entity Keys, ' +
            'subordinates, Trust Anchors and Trust Marks are entries in its ' +
            'own ou=oidfed, and its endpoints are under its own prefix. What ' +
            'crosses realms is DELIBERATE and signed: with ' +
            'oidfed.realmsAreSubordinates on, the default realm vouches for ' +
            'every other realm and they trust it, each chain verified like ' +
            'any other — resolved in process rather than over HTTP.' },
    { family: 'TLS certificate', state: 'none', by: 'shared',
      cards: ['PKI / X.509'],
      note: 'ONE CERTIFICATE FOR THE PROCESS, presented by the main port, ' +
            'by LDAPS 636 and by the embedded debugger\'s listener. What a ' +
            'socket presents is a property of the socket and not of a realm, ' +
            'and the first two carry every realm. This row read ' +
            '`TLS (8443 / 9443)` until 2026-09-16, ' +
            'when those two listeners were deleted: what a client ' +
            'certificate is worth is decided where it is USED, and that is ' +
            'in the realm the request arrived in.' },
    { family: 'SPIFFE', state: 'full', by: 'socket',
      cards: ['SPIFFE'],
      note: 'A TRUST DOMAIN, AN AUTHORITY, A REGISTRY AND A PAIR OF gRPC ' +
            'SOCKETS PER REALM since 2026-09-12 — this row read `none` until ' +
            'then and said one trust domain, one signing authority and four ' +
            'shared sockets. **THE DISCRIMINATOR IS THE ENDPOINT ADDRESS AND ' +
            'IT COULD NOT HAVE BEEN ANYTHING ELSE**: gRPC has a path and it ' +
            'is the METHOD — `/SpiffeWorkloadAPI/FetchX509SVID` is fixed by ' +
            'that specification and the SPIRE APIs by theirs — so a realm ' +
            'segment in it would be a method no conforming client calls. A ' +
            'realm is created with `spiffe.trustDomain` set to its DOMAIN ' +
            '(since 2026-09-18; it was `<realm>.<the process\'s>` before ' +
            'realms had one) and with SPIFFE OFF; turning it on builds that ' +
            'realm\'s authorities and binds a Workload API and a SPIRE ' +
            'Server API of its own, on Unix socket paths seeded when the ' +
            'realm was made — and on TCP only once somebody gives it an ' +
            'address (`spiffe.grpcHost`) and ports, which a realm is created ' +
            'without, because the ones it would inherit are the default ' +
            'realm\'s and already bound. ' +
            'Join tokens are per realm too, because a join token is a ' +
            'credential for joining a trust domain. **WHAT IS STILL SHARED ' +
            'IS THE PROCESS\'S OWN FOUR SOCKETS**, which belong to the ' +
            'default realm and stay bound whatever `spiffe.enabled` says — a ' +
            'socket that vanished would read as a service that had stopped' +
            '. The FEDERATED bundles are a realm\'s own since 2026-09-12, ' +
            'and none may be registered under a trust domain any realm of ' +
            'this service serves.' },
    { family: 'Embedded debugger', state: 'none', by: 'shared',
      cards: [],
      note: 'One listener for the process (`debugger.port`), signed in to ' +
            'through the DEFAULT realm\'s authorization server and open ' +
            'only to that realm\'s console administrators. A realm\'s own ' +
            'administrators are refused it, because it is a surface of the ' +
            'process and not of any realm.' },
    { family: 'Persistence and cluster', state: 'none', by: 'shared',
      cards: [],
      note: 'One store for the process — memory, an LDIF file per realm, or ' +
            'one postgres database — and one cluster membership, lease and ' +
            'fencing token. Every per-realm store above keeps its rows ' +
            'under its realm in that store and is removed with the realm; ' +
            'what is shared is the store itself, the connection to it and ' +
            'the nodes that share it.' }
  ];
}

// ---------------------------------------------------------------------------
// THE REALMS NAMESPACE OF THE SERVER'S PROSE (#543 phase 2b): each support
// row's `family` and `note`, which `GET /admin-api/realms` carries as
// `support`. `by` and `state` are codes, `cards` names `sts_metadata.ts`'s
// cards, and a retiring realm's `why`, `refusing` and `finish` are the
// refusal's own text, which stays English. A row is keyed by its family made
// a slug rather than by its place, so a row added in the middle moves no
// other row's key.
// ---------------------------------------------------------------------------
/**
 * The `/admin-api` routes whose answers carry this file's prose (#543).
 */
const PROSE_ROUTES = ['/admin-api/realms'];

/**
 * Extracts the realms namespace (#543 phase 2b): every support row's family
 * and note.
 *
 * `server_prose` is required here, LAZILY: `helpers.js` requires this file at
 * load and `server_prose` requires `helpers.js`.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  const harvest = require('./server_prose').harvest;
  const rows = {};
  realmSupport().forEach(function (row) {
    const slug = String(row.family).toLowerCase()
      .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    rows[slug] = { family: row.family, note: row.note };
  });
  const out = harvest('realms.support', rows, ['family', 'note']);
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * Trust realms: several logical copies of this service in one process,
 * told apart by a path prefix.
 *
 * The realm is ambient (AsyncLocalStorage), so settings, URLs and stores
 * declared with `map()`, `arr()` or `obj()` follow it without being edited.
 * @namespace
 */
module.exports = {
  DEFAULT_ID: DEFAULT_ID,
  DEFAULT_REALM: DEFAULT_REALM,
  active: active,
  current: current,
  currentId: currentId,
  isDefault: isDefault,
  run: run,
  bind: bind,
  get: get,
  // For `keystore.js` (2026-11-18): a key set or row of a realm this process
  // removed is neither adopted nor written.
  acceptsRows: acceptsRows,
  list: list,
  count: count,
  create: create,
  createdTag: createdTag,
  update: update,
  remove: remove,
  setOverride: setOverride,
  clearOverride: clearOverride,
  // A failed operation's realm field, put back without journalling (#2454).
  restorePersistedField: restorePersistedField,
  validateId: validateId,
  validateDomain: validateDomain,
  normalizeDomain: normalizeDomain,
  domainOf: domainOf,
  inventedMailOf: inventedMailOf,
  baseDnOf: baseDnOf,
  baseDnOfDomain: baseDnOfDomain,
  reserve: reserve,
  reserved: reserved,
  pathSegment: pathSegment,
  prefixOf: prefixOf,
  currentPrefix: currentPrefix,
  href: href,
  matchPath: matchPath,
  estLabelPath: estLabelPath,
  isEstLabel: isEstLabel,
  onCreate: onCreate,
  onRemove: onRemove,
  // #1938: what a process holds for a realm it never defined, forgotten once
  // the store's realm list no longer names it (`persistence.js`).
  onForget: onForget,
  heldUnarrivedIds: heldUnarrivedIds,
  forgetUnarrived: forgetUnarrived,
  onRetire: onRetire,
  retire: retire,
  isRetiring: isRetiring,
  retiringRefusal: retiringRefusal,
  retiringState: retiringState,
  onChange: onChange,
  generation: generation,
  realmContext: realmContext,
  keyed: keyed,
  map: map,
  arr: arr,
  obj: obj,
  sharedMap: sharedMap,
  expiryField: expiryField,
  setPersistObserver: setPersistObserver,
  setOnDemandReader: setOnDemandReader,
  unknownRealmPath: unknownRealmPath,
  handles: handles,
  handleFor: handleFor,
  realmSupport: realmSupport,
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose
};
