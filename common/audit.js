// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: audit.js
//
// ---------------------------------------------------------------------------
// THE AUDIT LOG: what happened here, in the order it happened, as a list of
// discrete events rather than as counters.
//
// admin_stats.js already answers "how much" — 412 calls, 63 tokens, 9 users.
// This answers "what, when, and to whom", which is a different question and the
// one nobody could ask before: the counters cannot tell you that somebody
// deleted `uid=bob,ou=users` at 14:02, that the delete came in over LDAPS, and
// that the same minute a token was revoked from the console. Those are three
// rows here and three numbers that each went up by one over there.
//
// It is a LIBRARY, like admin_stats.js and dpop.js — it registers no route, so
// its position in the require order does not matter and it cannot be the reason
// a route is missing. `admin-core/admin_views.ts` builds /admin/audit and
// `GET /admin-api/audit` from it; this file holds the events and none of the
// HTML.
//
// **It requires helpers.js, config.js, realms.js, the error-code table, the
// replication fan-in and client_address.js (which helpers.js already loads),
// and NOTHING ELSE in this repository — none of them requires it back — and
// that is load-bearing rather than tidy.** It is called
// from app.js's call log, from admin_stats.js's recordAuthentication(), from
// authn.js's session store and from every LDAP handler — which is most of the
// service. Anything
// this file required, all of those would require transitively, and the cycles
// rule 2 of the architecture exists to avoid would be one careless import away.
// In particular it must NOT require admin_stats.js: that module requires THIS
// one, so the identity normalisation this file would like is passed IN by the
// one caller that has already done it.
//
// ---------------------------------------------------------------------------
// FIVE THINGS ARE WORTH KNOWING BEFORE READING FURTHER.
//
// **Outside product mode on postgres it is in memory and dies with the
// process**, like the counters, the sessions and the signing key: an audit log
// that outlived the key that signed the tokens it describes would be worse
// than none. Where minted state persists — product mode on a postgres store — the ring is
// written down with it, beside the key that now survives a restart too
// (persistence/CLAUDE.md, and the declaration of `events` below).
//
// **No credential is ever recorded.** Not a password, not a bearer token, not
// an assertion, not a request or response body. An event carries the FACTS of
// what happened — who, what, where, the outcome — and the identifiers already
// safe to show (a `jti`, a DN, a session id prefix). The temptation to record
// the body of an admin POST so the page can say what changed is real and is
// refused here: those bodies carry pasted JWTs. The one thing read out of a
// body is the `action` field, by name, capped in length — see actionOf().
//
// **Recording never fails an operation.** Every entry point is wrapped, and a
// throw out of here is logged and swallowed. The same rule signJwt()'s recorder
// and the directory's user observer follow, and for the same reason: the tail
// must not wag the dog. An audit log that could refuse a bind would be a worse
// bug than a missing row.
//
// **ONE ACT PRODUCES SEVERAL EVENTS, on purpose.** Signing in at
// /authn/login writes three: the HTTP call (`protocol.call`), the credential
// being accepted (`authentication`), and the session that came out of it
// (`session.start`). They are not duplicates — they are three different facts
// at three different layers, and collapsing them would mean choosing which of
// the three questions this page can answer. The page says this where somebody
// reading a list of three rows for one sign-in will see it.
//
// **THIS LOG OBSERVES ITSELF.** Fetching /admin/audit is admin console access,
// so it records an `admin.view` event, so the list is one row longer than it
// was when you asked. That is not a defect to engineer around: suppressing it
// would mean an audit log with a blind spot exactly where somebody reading the
// audit log stands. It is stated on the page instead, and `?category=` is how
// you read past it.
// ---------------------------------------------------------------------------

const { log } = require('./helpers');
// TRUST REALMS: the stores below are partitioned by realm. It requires
// config.js and nothing else here, so it cannot join a cycle and it registers
// no route, so its position is not a position at all.
const realms = require('./realms');
const config = require('./config');
// THE FAN-IN FOR OTHER PROCESSES' EVENTS. A LIBRARY (rule 3) that registers no
// route and requires only `config` and `realms`, so it can be required from
// here without closing a cycle or moving anything. With one process it answers
// an empty array and this file behaves exactly as it always has.
const replication = require('../persistence/persistence_replication');
// THE ERROR CODES. A LEAF that requires nothing at all, so it cannot close a
// cycle from here — which matters, because this file is required by most of
// the service. See common/error_codes.js for why a code is recorded here and
// never sent to the client whose request produced it.
const errorCodes = require('./error_codes');
// A LEAF: a row is written outside the caller's unit of work (#1590 P1).
const writeScope = require('../persistence/write_scope');
// WHO A REQUEST CAME FROM (2026-09-18). A LEAF (rule 3) that `helpers.js`
// already requires, so it adds nothing to what this file loads.
const clientAddress = require('./client_address');
// THE ONE CRYPTO MODULE (rule 3r), for its constant-time compare of the
// checksums below (ASVS 5.0.0 11.2.4). A LEAF that requires nothing here and
// that `helpers.js` has already loaded, so this is a cache hit.
const { constantTimeEquals } = require('./crypto');
const { AsyncLocalStorage } = require('async_hooks');

// ---------------------------------------------------------------------------
// THE SEQUENCE NUMBER AND THE ORIGIN OF A ROW (#465), both required LAZILY,
// which kept two files out of the parent project's in-process Kerberos COPY
// closure that reached this file (an obligation until #1280; the
// arrangement stands).
// `seq_allocator` hands out a number unique across every process of the
// service; the origin is this process's stable name in the store, or '' with
// no shared store. Neither throws: a failure is the caller's own counter and
// an empty origin.
// ---------------------------------------------------------------------------
const seqAllocator = {
  next: function next(name, local) {
    log.debug("Entering next().");
    let allocator = null;
    try {
      allocator = require('./seq_allocator');
    } catch (e) {
      log.debug("Caught in next(): " + ((e && e.message) || e));
      allocator = null;
    }
    log.debug("Leaving next().");
    return allocator ? allocator.next(name, local) : local();
  }
};

/**
 * This process's stable origin in the store, or '' without a shared store.
 *
 * @returns the origin
 */
function processOrigin() {
  log.debug("Entering processOrigin().");
  let origin = '';
  try {
    origin = String(require('../persistence/persistence').originId() || '');
  } catch (e) {
    log.debug("Caught in processOrigin(): " + ((e && e.message) || e));
    origin = '';
  }
  log.debug("Leaving processOrigin().");
  return origin;
}

// ---------------------------------------------------------------------------
// The cap, read WHERE IT IS USED rather than captured at require time.
//
// `audit.maxEvents` is a runtime setting — /admin/config and POST
// /admin-api/config/set can change it while the service runs — and a
// module-level `const` is the one thing those two cannot reach. Reading it per
// call is what makes the console's own control work; a captured copy fails in
// the direction that looks like the console is broken.
// ---------------------------------------------------------------------------
function maxEvents() {
  log.debug("Entering maxEvents().");
  log.debug("Leaving maxEvents().");
  return config.value('audit.maxEvents');
}

// Whether an ordinary protocol endpoint call is worth a row. On by default,
// because "all protocol endpoint interaction" is what this log was asked for —
// but it is far and away the noisiest source (every JWKS poll, every metadata
// fetch), and somebody watching the directory or the console wants to be able
// to turn the firehose off without losing the rest. Read here, per call, for
// the same reason the cap is.
function protocolCallsRecorded() {
  log.debug("Entering protocolCallsRecorded().");
  log.debug("Leaving protocolCallsRecorded().");
  return config.value('audit.protocolCalls');
}

// ---------------------------------------------------------------------------
// THE VOCABULARY.
//
// Two tables rather than two hand-written lists in the console's <select>
// elements: the page and the API both build their filters from these, so a
// category or an action cannot exist in the log and be unfilterable, nor be
// offered as a filter and never occur.
//
// The categories are the layers this service has anything to say about.
// They are deliberately not "protocols" — a sign-in over WS-Federation and one
// over OIDC are both `authentication`, because what an auditor asks is "who got
// in", not "through which endpoint" (that is on the row).
// ---------------------------------------------------------------------------
/**
 * The layers an audit event can belong to, each with its label and a sentence
 * on what it covers; the console's and the API's filters are built from it.
 */
const CATEGORIES = [
  { category: 'authentication', label: 'Authentication',
    what: 'A credential was ACCEPTED, in any of the sixteen protocol ' +
          'families here. Recorded at the single funnel every one of them ' +
          'already passes through, so this is one place and not sixteen. ' +
          'SCIM joined late and SPIFFE later still. SCIM: three of the ' +
          'schemes its endpoints accept — Basic, Digest and HOBA — present a ' +
          'credential on every request, and accepting one is an ' +
          'authentication. Its other three do not appear here, because each ' +
          'continues an authentication recorded elsewhere: an access token ' +
          'was accepted when it was issued, a session cookie when its ' +
          'session began, and a client certificate once per CONNECTION ' +
          'rather than once per request. SPIFFE is the sixteenth and reaches ' +
          'this in three ways: an X509-SVID presented over mutual TLS at the ' +
          'SPIRE Server API (once per connection, for the reason a client ' +
          'certificate is), an agent attesting, and a JWT-SVID verified at ' +
          'ValidateJWTSVID. Being ISSUED an SVID is not one of them. A ' +
          'refusal of an attempt is `authentication.refused` beside the ' +
          'acceptance: the same detail, outcome refused, and no counter ' +
          'moved (#954). The application page lists both, and ' +
          '`session.refuse` and `session.refused` when they name it.' },
  { category: 'session', label: 'Sessions',
    what: 'A browser sign-on session was created or ended. Shared between ' +
          'OAuth 2.0 / OIDC and WS-Federation, so a WS-Federation sign-out ' +
          'and an /oauth2/logout produce the same row.' },
  { category: 'directory', label: 'Directory',
    what: 'The embedded LDAP directory: entries created, deleted, updated, ' +
          'renamed and queried, over plain 389 and over LDAPS 636 alike.' },
  { category: 'admin', label: 'Admin console',
    what: 'Every page of /admin that was viewed and every form that was ' +
          'posted. Includes the request that drew the page you are reading.' },
  { category: 'api', label: 'Management API',
    what: 'Every call into /admin-api, read and write alike.' },
  { category: 'application', label: 'Applications',
    what: 'An application — an OAuth client, an OIDC relying party, a SAML ' +
          'service provider, a WS-Federation application, a WS-Trust relying ' +
          'party, a Kerberos service — was seen for the first time, or ' +
          'recorded something new. The counterpart of the authentication row ' +
          'above: that one says WHO, this one says WHAT THEY WERE SIGNING IN ' +
          'TO. One act commonly writes both.' },
  { category: 'protocol', label: 'Protocol endpoints',
    what: 'Every other HTTP endpoint: the token endpoint, the KDC proxy, the ' +
          'credential endpoint, the metadata documents, all of it.' },
  // SPIFFE is its own category rather than rows under `application` or
  // `authentication`, and the reason is that a SPIFFE row answers a question
  // neither of those does. An SVID is not an authentication — nothing
  // authenticated to get one — and a registration entry is not an application
  // sighting, it is CONFIGURATION deciding what will be issued later. The two
  // gRPC surfaces also arrive on a channel nothing else here uses, so folding
  // them into `protocol` would put them in a filter that means "HTTP endpoint"
  // everywhere else.
  { category: 'spiffe', label: 'SPIFFE',
    what: 'The three server-side SPIFFE surfaces: an SVID minted, a ' +
          'registration entry created, changed or deleted, an agent ' +
          'attesting, and the trust bundle being fetched or federated. An ' +
          'SVID row is NOT an authentication row — being ISSUED a credential ' +
          'is not presenting one — so an issuance is here and never in ' +
          '`authentication`. What IS in both is a credential PRESENTED to ' +
          'one of these surfaces and accepted: an X509-SVID over mutual TLS, ' +
          'an agent attesting, a JWT-SVID validated. Those write an ' +
          'authentication row as well, at the funnel, the way one act writes ' +
          'rows at several layers everywhere else here.' },
  // SHARED SIGNALS IS ITS OWN CATEGORY FOR A REASON THAT IS ALMOST THE
  // OPPOSITE OF SPIFFE'S. Every other row in this log records something a
  // caller asked this service to do. An SSF row records something this
  // service did BECAUSE SOMETHING HAPPENED — an event transmitted to a
  // receiver that made no request, a push refused by that receiver, an event
  // pushed AT this service by somebody else. Filed under `protocol` those
  // would sit among rows that all answer the question "who called what",
  // which is the one question they do not answer.
  //
  // Note what is NOT here: accepting the credential on a stream management
  // call is an `authentication` row at the funnel, like every other family's,
  // and the stream it then changed is a row here. One act, two layers.
  { category: 'signals', label: 'Shared Signals',
    what: 'The Shared Signals Framework: a stream agreed, changed or ' +
          'deleted, a subject added or removed, a status moved, and every ' +
          'Security Event Token this service TRANSMITTED or RECEIVED — ' +
          'including the ones a receiver refused, which is the row that ' +
          'matters most, because a refused push is invisible from the ' +
          'receiving end by definition.' },

  // AUTHORIZATION IS NOT AUTHENTICATION AND THIS IS THE ONE CATEGORY THAT
  // RECORDS A REFUSAL AS ITS ORDINARY OUTPUT. Every other category here logs
  // that something was accepted or issued; a Deny is not an error and is not
  // an exception — it is the answer. Filing these under `authentication`
  // would put "who are you" and "may you" in one filter, which is exactly the
  // conflation XACML exists to undo.
  { category: 'authorization', label: 'XACML',
    what: 'Authorization decisions: what the PDP was asked, what it ' +
          'answered, and — separately — what the embedded PEP DID with that ' +
          'answer. The two are separate rows on purpose: a PDP that says ' +
          'Indeterminate and a deny-biased PEP that refuses are one event ' +
          'to a user and two decisions by two components, and when they ' +
          'disagree with somebody\'s expectation it is always because only ' +
          'one of them was being looked at. Policy changes are LDAP rows ' +
          'against ou=policies, not rows here, because the repository is ' +
          'the directory.' },

  // A FAILURE THAT BELONGS TO NO REQUEST. Every other category records
  // something a caller did or something that happened to a stream; a store
  // that could not be written, a worker that stopped answering and an
  // outbound request that failed are none of those, and filed under
  // `protocol` they would sit among rows that all answer "who called what".
  // It exists for the error codes (common/error_codes.js), and a row here
  // always carries one.
  { category: 'service', label: 'Service',
    what: 'Failures of something this service does on its own rather than ' +
          'in answer to one request: persistence, coordination between ' +
          'processes, the worker pools, key and secret handling, background ' +
          'tasks and outbound requests. Every row carries an error code.' },
  // THE MAIL CHANNEL (#63, 2026-09-22). Its own layer because what an
  // auditor asks of it is its own question — "what did this service tell
  // whom, and when" — and a row names the recipient and the category and
  // NEVER the body: a reset link in the audit log would be a credential in
  // the audit log.
  { category: 'mail', label: 'Mail',
    what: 'A message was queued, sent, captured, dead-lettered or refused ' +
          '(a rate ceiling, an opt-out, no address), and the mail ' +
          'channel\'s own acts: a retry, a test message, a template saved. ' +
          'A row names the recipient and the category, never the body.' },
  // THE TRANSACTION REGISTRY (#2447). Its own category because the question
  // is "was this identifier used, and by whom", and the row names the hash
  // of the identifier. The identifier itself is a secret for one call.
  { category: 'transaction', label: 'Transactions',
    what: 'A transaction was created, redeemed, settled, revoked, retired, ' +
          'or refused. The row names the hash of the id and, once one ' +
          'exists, the redemption id. It does not carry the id or the ' +
          'status handle.' }
];

/**
 * Every audit action, each with its category and label; the console's and the
 * API's filters are built from it.
 */
const ACTIONS = [
  { action: 'authentication', category: 'authentication',
    label: 'A credential was accepted' },
  // THE ATTEMPT THAT DID NOT GET IN (#954). Recorded beside the acceptance
  // rather than inside it: recordAuthentication() counts, and a refusal is
  // not an acceptance. The application's Authentication attempts tab reads
  // both, plus session.refuse and session.refused when they name the
  // application. No credential is on the row — the note is a reason token.
  { action: 'authentication.refused', category: 'authentication',
    label: 'A credential was refused' },

  // ---------------------------------------------------------------------
  // THE USER PORTAL (2026-09-06). The first surface here where a PERSON acts
  // on their own account rather than an operator acting on somebody else's —
  // which is why these are `authentication` rows and not `console` ones: the
  // actor and the target are the same person.
  //
  // The two REFUSALS are registered beside the successes deliberately. A
  // password change that was refused, and an activation link that did not
  // verify, are the rows somebody investigating an account takeover actually
  // needs — and an audit log that recorded only what worked would be a log of
  // everything except the attack.
  // ---------------------------------------------------------------------
  { action: 'portal.activate', category: 'authentication',
    label: 'Somebody completed account setup from an activation link' },
  { action: 'portal.activate.refused', category: 'authentication',
    label: 'An activation link was refused' },
  { action: 'portal.password.changed', category: 'authentication',
    label: 'Somebody changed their own password' },
  // AT SIGN-IN, BECAUSE THEY HAD TO (2026-09-13): `pwdReset` on the entry.
  { action: 'authn.password.changed', category: 'authentication',
    label: 'Somebody changed a password they were required to change at ' +
           'sign-in' },
  { action: 'portal.password.refused', category: 'authentication',
    label: 'A password change was refused' },
  { action: 'portal.password.csrf', category: 'authentication',
    label: 'A portal form was refused for a bad CSRF token' },
  // THE SIGN OUT BUTTON (2026-09-06), and its refusal beside it for the reason
  // the paragraph above gives. It is ONE ROW for the act, in the portal's own
  // vocabulary; the sessions it ends each write their own `session.end` through
  // `dropSession()`, so this does not count them again — rule 3c.
  { action: 'portal.signout', category: 'authentication',
    label: 'Somebody signed out of the user portal' },
  { action: 'portal.signout.csrf', category: 'authentication',
    label: 'A portal sign-out was refused for a bad CSRF token' },
  { action: 'portal.key.enrolled', category: 'authentication',
    label: 'Somebody enrolled a security key on their own account' },
  { action: 'portal.key.removed', category: 'authentication',
    label: 'Somebody removed a security key from their own account' },
  { action: 'portal.key.renamed', category: 'authentication',
    label: 'Somebody renamed one of their own passkeys' },
  // A PERSON'S OWN TLS CLIENT CERTIFICATE (2026-09-13), on
  // /portal/signing-key. `issued` is the moment a private key left this
  // service, which is the row somebody investigating a certificate sign-in
  // they did not expect goes looking for; `revoked` is the person putting one
  // on their issuer's list.
  { action: 'portal.tls-client.issued', category: 'authentication',
    label: 'Somebody issued themselves a TLS client certificate' },
  { action: 'portal.tls-client.revoked', category: 'authentication',
    label: 'Somebody revoked one of their own TLS client certificates' },
  { action: 'activation.issued', category: 'authentication',
    label: 'An administrator issued an activation link' },
  // A PASSWORD RESET LINK SPENT, AND A SECOND FACTOR ENROLLED AT SIGN-IN
  // BECAUSE ONE IS REQUIRED (2026-09-13). The refusal beside the success for
  // the reason the password rows above give.
  { action: 'portal.password-reset', category: 'authentication',
    label: 'Somebody set a new password from a password reset link' },
  { action: 'portal.password-reset.refused', category: 'authentication',
    label: 'A password reset link was refused' },
  { action: 'authn.mfa.enrolment.required', category: 'authentication',
    label: 'A sign-in was asked to set up a required second factor' },
  { action: 'authn.mfa.enrolment.started', category: 'authentication',
    label: 'An authenticator app secret was shown at sign-in' },
  // #246: an administrator OFFERED a second factor, and whether they
  // declined it; and either kind of set-up step at an elevated risk.
  { action: 'authn.mfa.enrolment.offered', category: 'authentication',
    label: 'An administrator with no second factor was offered one' },
  { action: 'authn.mfa.enrolment.declined', category: 'authentication',
    label: 'An administrator ignored the offer and signed in with a password' },
  { action: 'authn.second-factor.skipped', category: 'authentication',
    label: 'A remembered browser stood in for the second factor (#265)' },
  { action: 'authn.mfa.enrolment.at-risk', category: 'authentication',
    label: 'A second factor was set up at a sign-in of elevated risk' },
  { action: 'authn.mfa.enrolled', category: 'authentication',
    label: 'Somebody set up a required second factor at sign-in' },
  // #724: account recovery held to the passkey it replaces.
  { action: 'authn.recovery.refused', category: 'authentication',
    label: 'The passkey policy refused a self-service account recovery' },
  { action: 'authn.recovery.limited', category: 'authentication',
    label: 'A sign-in after an account recovery was limited to registering ' +
           'a passkey' },
  { action: 'authn.recovery.completed', category: 'authentication',
    label: 'A passkey or a PIV card signed somebody in after an account ' +
           'recovery' },
  { action: 'authn.sign-in.started-over', category: 'authentication',
    label: 'Somebody left a sign-in step and started the sign-in over' },

  // ---------------------------------------------------------------------
  // THE AUTHENTICATOR APP (RFC 6238), 2026-09-10. Five rows for what is one
  // control on one page, and the split is the same one the password rows above
  // make: what was STARTED, what SUCCEEDED, and every way it was refused.
  //
  // **`started` IS NOT NOISE AND IS THE ROW MOST WORTH HAVING.** It is the
  // moment this service MINTED A SHARED SECRET and showed it to a browser. The
  // enrolment that follows may never happen — the secret expires unconfirmed —
  // so a log holding only `enrolled` would have no record at all of a secret
  // having been handed out, which is the one event somebody investigating a
  // compromised account would go looking for.
  //
  // `removed` is registered as its own row rather than folded into a generic
  // credential change because of what it MEANS: an account that required two
  // factors requires one now, and that is a downgrade somebody should be able
  // to filter for.
  { action: 'portal.mfa.started', category: 'authentication',
    label: 'Somebody was shown a new authenticator-app secret' },
  { action: 'portal.mfa.enrolled', category: 'authentication',
    label: 'Somebody set up an authenticator app on their own account' },
  { action: 'portal.mfa.refused', category: 'authentication',
    label: 'An authenticator-app setup was not confirmed' },
  { action: 'portal.mfa.removed', category: 'authentication',
    label: 'Somebody removed the authenticator app from their own account' },
  { action: 'portal.mfa.csrf', category: 'authentication',
    label: 'An authenticator-app change was refused for a bad CSRF token' },
  // A ONE-TIME CODE TOKEN (#1955 P4), the same acts for an HOTP token, and
  // its resynchronisation from two consecutive codes.
  { action: 'portal.hotp.started', category: 'authentication',
    label: 'Somebody was shown a new one-time code token secret' },
  { action: 'portal.hotp.enrolled', category: 'authentication',
    label: 'Somebody set up a one-time code token on their own account' },
  { action: 'portal.hotp.refused', category: 'authentication',
    label: 'A one-time code token setup was not confirmed' },
  { action: 'portal.hotp.removed', category: 'authentication',
    label: 'Somebody removed the one-time code token from their own account' },
  { action: 'portal.hotp.resynced', category: 'authentication',
    label: 'Somebody resynchronised their one-time code token' },
  { action: 'portal.hotp.resync-refused', category: 'authentication',
    label: 'A one-time code token was not resynchronised' },
  // A YUBIKEY OTP (#1955 P5). The programming line is never on the row.
  { action: 'portal.yubiotp.started', category: 'authentication',
    label: 'Somebody was shown a YubiKey OTP programming line' },
  { action: 'portal.yubiotp.enrolled', category: 'authentication',
    label: 'Somebody set up a YubiKey OTP on their own account' },
  { action: 'portal.yubiotp.refused', category: 'authentication',
    label: 'A YubiKey OTP setup was not confirmed' },
  { action: 'portal.yubiotp.removed', category: 'authentication',
    label: 'Somebody removed the YubiKey OTP from their own account' },
  { action: 'portal.yubiotp.claimed', category: 'authentication',
    label: 'Somebody claimed an imported YubiKey OTP' },
  { action: 'portal.yubiotp.claim-refused', category: 'authentication',
    label: 'A YubiKey OTP was not claimed' },
  // The same two acts inside an ACTIVATION, which is a different situation and
  // therefore a different row: nobody is signed in, and what authorises it is a
  // single-use link rather than a session. A reader filtering for "who set up a
  // second factor without ever having signed in" is asking about exactly these.
  { action: 'portal.activate.mfa.started', category: 'authentication',
    label: 'An authenticator-app secret was shown while an activation link ' +
           'was being spent' },
  { action: 'portal.activate.mfa.refused', category: 'authentication',
    label: 'An authenticator app was not confirmed during activation' },
  // And a security key's ceremony inside an activation (2026-10-01), for the
  // same reason: the link authorised it, not a session.
  { action: 'portal.activate.key.started', category: 'authentication',
    label: 'A security key ceremony was started while an activation link ' +
           'was being spent' },
  { action: 'portal.activate.key.enrolled', category: 'authentication',
    label: 'A security key was registered while an activation link was ' +
           'being spent' },
  { action: 'portal.activate.key.refused', category: 'authentication',
    label: 'A security key was not registered during activation' },

  { action: 'session.start', category: 'session',
    label: 'A sign-on session was created' },
  { action: 'session.end', category: 'session',
    label: 'A sign-on session was ended' },
  // THE CONSOLE'S OR THE PORTAL'S TOKENS, RENEWED WITH A REFRESH TOKEN
  // (2026-09-12). Not `session.start`: the session is the same one, nobody
  // authenticated, and a row that said a session started would make one
  // sign-in look like several. A renewal the token endpoint REFUSED is this
  // action too, `refused` and coded — the session is then ended, and that
  // writes its own `session.end`.
  { action: 'session.renew', category: 'session',
    label: 'A hosted surface renewed its tokens within the same session' },
  // DEVICE BOUND SESSION CREDENTIALS (#725): a sign-on session bound to a
  // key its browser holds, and the bound cookie renewed on a proof of it.
  { action: 'authn.session.bound', category: 'session',
    label: 'A sign-on session was bound to a key its browser holds' },
  { action: 'authn.session.refreshed', category: 'session',
    label: 'A device-bound session\'s cookie was renewed on a proof of its ' +
           'key' },
  // A BROWSER THAT DECLINED TO BIND (#743). Secure-Session-Skipped is
  // recorded on the session and is not a failure of the sign-in. A
  // malformed header is the same action with outcome failure.
  { action: 'authn.session.binding-skipped', category: 'session',
    label: 'A sign-on session skipped device binding' },

  // THE TWO THE PROTOCOL-INDEPENDENT LOGOUT WRITES, and they are `session`
  // rather than a category of their own because that is what they are ABOUT —
  // even though a global logout also revokes tokens, discards codes, drops
  // directory connections and stamps a Kerberos principal. A category per
  // family would be six categories for one act.
  //
  // They are ONE ROW PER ACT and not one per thing ended, which is rule 3c's
  // no-double-counting read the other way: every session ended writes its own
  // `session.end` through dropSession(), so a row per item here would count the
  // same sign-out twice at two layers. What these add is the fact none of those
  // rows can carry — that they were one act, asked for by one person, at one
  // moment — and the counts of what could NOT be ended, which is the half of a
  // global logout nothing else records anywhere.
  { action: 'logout.global', category: 'session',
    label:
      'Everything held for one identity was ended, across every protocol' },
  { action: 'logout.selective', category: 'session',
    label: 'Named sessions or credentials were ended for one identity' },
  // OPENID CONNECT BACK-CHANNEL LOGOUT 1.0 (2026-09-17, #36). ONE ROW PER
  // DELIVERY, written when it reaches its final state — sent, or failed with
  // its code — and never one per attempt: a relying party that is down would
  // otherwise write a row per retry. `oauth-oidc/backchannel_logout.ts`.
  { action: 'logout.backchannel', category: 'session',
    label: 'A back-channel Logout Token reached a relying party, or finally ' +
           'did not' },
  // THE SCHEDULER (2026-09-22, #49). A row when a run fails or is
  // abandoned, and one when a run is queued by hand. A run that succeeded
  // is the run row only (`scheduler.runs`); it is not an audit event, so
  // an export does not send one. Never one per tick.
  // `cluster/scheduler.ts`.
  // THE MAIL CHANNEL (#63). One row when a message is QUEUED and one when it
  // reaches its final state — sent, captured or dead — never one per
  // attempt; and one per message the channel REFUSED to queue.
  // `common/mail.ts`.
  { action: 'mail.queued', category: 'mail',
    label: 'A message was queued for a recipient' },
  { action: 'mail.sent', category: 'mail',
    label: 'A message was accepted by the transport, or captured' },
  { action: 'mail.dead', category: 'mail',
    label: 'A message was not delivered and is a dead letter' },
  { action: 'mail.refused', category: 'mail',
    label: 'A message was not queued (rate ceiling, opt-out, no address, ' +
           'no transport)' },
  { action: 'mail.reset-requested', category: 'mail',
    label: 'A person asked for a self-service password reset link; the row ' +
           'says whether one was sent, and the form never does' },
  { action: 'mail.retry', category: 'mail',
    label: 'A dead letter was queued again by an administrator' },
  { action: 'mail.template', category: 'mail',
    label: 'A realm\'s message template was saved or reset' },
  // A REALM'S SIGN-IN LOGO (#717), uploaded or removed.
  { action: 'branding.logo', category: 'admin',
    label: 'A realm\'s sign-in logo was uploaded or removed' },
  { action: 'mail.verified', category: 'mail',
    label: 'A person verified the address on their entry' },
  { action: 'mail.preferences', category: 'mail',
    label: 'A person changed which optional messages they receive' },
  { action: 'scheduler.run', category: 'service',
    label: 'A scheduled job ran, was queued by hand, or was taken over' },
  { action: 'scheduler.step-down', category: 'service',
    label: 'The scheduler\'s leader was asked to stand down' },
  // SIGNING KEY ROTATION (2026-09-22, #42). One row per act, however many
  // units it moved: `common/signing_rotation.ts`.
  { action: 'keys.rotate', category: 'service',
    label: 'A realm\'s signing keys were rotated' },
  { action: 'keys.rotate.emergency', category: 'service',
    label: 'A realm\'s signing keys were rotated in an EMERGENCY: ' +
           'certificates revoked for keyCompromise, sessions ended' },
  // A next key whose certificate was revoked (#1392). It had signed nothing,
  // so it is replaced rather than promoted.
  { action: 'keys.next-replaced', category: 'service',
    label: 'A realm\'s next signing key was replaced after its ' +
           'certificate was revoked' },
  // CLIENT-SECRET EXPIRY (#49 P5): the daily sweep's two warnings.
  { action: 'application.secret-expiring', category: 'admin',
    label: 'An application\'s client secret expires soon' },
  { action: 'application.secret-expired', category: 'admin',
    label: 'An application\'s client secret has expired' },
  { action: 'keys.retire', category: 'service',
    label: 'Retired signing keys past their grace were dropped' },
  // DATA ENCRYPTION KEYS (#391 P2): `common/data_key_rotation.ts`.
  // THE ROTATIONS AND RENEWALS #2220 PUT ON THE SCHEDULER (D1, D2): each is
  // written by its job, by the scheduler, never by a person.
  { action: 'pki.ca.renew', category: 'service',
    label: 'A certificate authority\'s certificate was renewed over its ' +
           'own key' },
  // #2354: a superseded CA key destroyed in its HSM token by its job.
  { action: 'pki.ca.hsm-key-destroy', category: 'service',
    label: 'A superseded certificate authority key was destroyed in the ' +
           'HSM' },
  { action: 'tls.server-certificate.renew', category: 'service',
    label: 'The listener certificate was renewed' },
  { action: 'keys.credential-signer.rotate', category: 'service',
    label: 'The dedicated credential signer\'s keys were rotated' },
  { action: 'keys.encryption.rotate', category: 'service',
    label: 'The request-object, KEM and credential request encryption keys ' +
           'were rotated' },
  { action: 'cluster.secret-rotated', category: 'service',
    label: 'A shared cluster secret was rotated' },
  { action: 'application.secret-rotated', category: 'service',
    label: 'An application\'s client secret was rotated automatically' },
  { action: 'persistence.database-password-changed', category: 'service',
    label: 'The database password was read again and changed' },
  { action: 'keys.data-key-rotate', category: 'service',
    label: 'Data encryption keys were rotated' },
  { action: 'keys.data-key-reencrypt', category: 'service',
    label: 'Values under superseded data encryption keys were re-sealed' },
  { action: 'keys.data-key-destroy', category: 'service',
    label: 'Superseded data encryption keys nothing is sealed under were ' +
           'destroyed' },
  // THE KEY-ENCRYPTION KEY ROTATED IN ITS KMS, BY HAND (#391 P5).
  { action: 'keys.kek-rotate', category: 'admin',
    label: 'The key-encryption key was rotated in its key management ' +
           'service and the data keys re-wrapped' },
  // A PINNED SIGNING KEY (#263): an operator's key pinned as a realm's signer
  // for one algorithm, and unpinned. `common/signing_rotation.ts`.
  { action: 'keys.pin', category: 'admin',
    label: 'A key pair was pinned as a realm\'s signing key for one ' +
           'algorithm' },
  { action: 'keys.unpin', category: 'admin',
    label: 'A pinned signing key was unpinned; the generated key signs ' +
           'again' },

  // OPENID FEDERATION (#132, 2026-09-23): a realm's Federation Entity Keys
  // (`oidfed/federation_keys.ts`) and its register (`oidfed/oidfed.ts`).
  { action: 'oidfed.key-minted', category: 'service',
    label: 'A realm\'s first Federation Entity Key was made' },
  { action: 'oidfed.key-rotated', category: 'service',
    label: 'A realm\'s Federation Entity Key was rotated' },
  { action: 'oidfed.key-revoked', category: 'service',
    label: 'A Federation Entity Key was revoked' },
  { action: 'oidfed.subordinate-set', category: 'admin',
    label: 'An entity was registered as a federation subordinate' },
  { action: 'oidfed.subordinate-removed', category: 'admin',
    label: 'A federation subordinate was removed' },
  { action: 'oidfed.anchor-set', category: 'admin',
    label: 'A federation Trust Anchor was configured' },
  { action: 'oidfed.anchor-removed', category: 'admin',
    label: 'A federation Trust Anchor was removed' },
  { action: 'oidfed.mark-type-set', category: 'admin',
    label: 'A Trust Mark type was registered for issuing' },
  { action: 'oidfed.remove-mark-type', category: 'admin',
    label: 'A Trust Mark type stopped being issued' },
  { action: 'oidfed.mark-policy-set', category: 'admin',
    label: 'A Trust Anchor\'s policy for a Trust Mark type was set' },
  { action: 'oidfed.remove-mark-policy', category: 'admin',
    label: 'A Trust Anchor\'s policy for a Trust Mark type was removed' },
  { action: 'oidfed.mark-issued', category: 'admin',
    label: 'A Trust Mark was issued' },
  { action: 'oidfed.mark-revoked', category: 'admin',
    label: 'A Trust Mark was revoked' },
  { action: 'oidfed.held-mark-added', category: 'admin',
    label: 'A Trust Mark issued to the realm was added to its Entity ' +
           'Configuration' },
  { action: 'oidfed.held-mark-removed', category: 'admin',
    label: 'A carried Trust Mark was removed' },
  { action: 'oidfed.act-refused', category: 'admin',
    label: 'An OpenID Federation act was refused for its input' },
  { action: 'oidfed.resolved', category: 'admin',
    label: 'An administrator resolved an entity\'s Trust Chain' },

  // The four the request that started this feature named, plus the two that
  // fall out of the same operations on something that is not a person. The
  // directory is SCHEMALESS, so what an entry IS cannot be read off an
  // objectClass — it is decided by placement, which is the same rule
  // /admin/groups uses and is why an add under ou=users is a user.create and
  // the identical add one level over is a group.create.
  // THE DEVICE REGISTER (#164, #218): one row per act on a device entry,
  // whichever door — the console, the API, Native SSO's eviction at a
  // person's bound, the person's own portal. `common/devices.ts`.
  { action: 'device.create', category: 'directory',
    label: 'A device was registered' },
  { action: 'device.browser.remembered', category: 'directory',
    label: 'A person asked for this browser to be remembered (#265)' },
  { action: 'device.update', category: 'directory',
    label: 'A device was changed: its label, owner, applications or status' },
  { action: 'device.delete', category: 'directory',
    label: 'A device was removed' },
  { action: 'device.evict', category: 'directory',
    label: 'A device was removed to make room at its person\'s bound' },
  // #256: Google's Android attestation status list revoked a chain.
  { action: 'device.attestation-revoked', category: 'directory',
    label: 'A device key is no longer attested: Google\'s Android ' +
           'attestation status list revokes its chain' },
  // EVERY WEBAUTHN CEREMONY, AND THE ALGORITHM MISMATCH (#943): one row per
  // registration or assertion at a door that runs one, successful or not —
  // what was offered, what was used, which client, how the authenticator
  // was reached, the browser's error name — and one when a person holding
  // a post-quantum passkey signed in with a classical one.
  // `authn/webauthn_ceremonies.ts` writes both and argues the fields.
  { action: 'webauthn.ceremony', category: 'authentication',
    label: 'A WebAuthn registration or assertion ran, completed or not' },
  { action: 'webauthn.algorithm-mismatch', category: 'authentication',
    label: 'A person holding a post-quantum passkey signed in with a ' +
           'classical one' },
  // A CLIENT THIS REALM STOPPED OFFERING ML-DSA TO (#1112): enough
  // registrations from one browser, system and major version failed with
  // NotSupportedError, and none succeeded, within the window.
  // `common/passkey_clients.ts` writes it, once per client learned.
  { action: 'webauthn.client.learned', category: 'authentication',
    label: 'A client stopped being offered ML-DSA at passkey registration' },
  { action: 'webauthn.attestation-revoked', category: 'authentication',
    label: 'A security key\'s attestation is no longer trusted: Google\'s ' +
           'Android attestation status list revokes its chain' },
  // THE HARDWARE TOKEN REGISTER (#1955): a token recorded from attestation,
  // a credential added to it, a change of holder, and the lost-key act.
  // `common/hardware_tokens.ts` writes all four.
  { action: 'hardware-token.create', category: 'directory',
    label: 'A hardware token was recorded from attestation' },
  { action: 'hardware-token.credential-add', category: 'directory',
    label: 'A credential was added to a hardware token' },
  { action: 'hardware-token.holder-change', category: 'directory',
    label: 'A hardware token was registered by another person than the ' +
           'one who held it' },
  { action: 'hardware-token.lost', category: 'directory',
    label: 'A hardware token was reported lost and its credentials retired' },
  { action: 'hardware-token.unblock', category: 'directory',
    label: 'A lost or stolen hardware token was unblocked by an ' +
           'administrator' },
  { action: 'hardware-token.merge', category: 'directory',
    label: 'Two hardware token records of one device were merged by an ' +
           'administrator' },
  { action: 'hardware-token.name-maker', category: 'directory',
    label: 'The maker of a hardware token was named by an administrator' },
  { action: 'hardware-token.entry-removed', category: 'directory',
    label: 'A hardware token was removed from a person\'s entry, ' +
           'and their credentials on it left the register' },
  { action: 'hardware-token.entry-refused', category: 'directory',
    label: 'A token written onto a person\'s entry was refused and ' +
           'put back as recorded' },
  // THE OATH TOKEN INVENTORY (#1955 P4): a PSKC seed file imported (or
  // refused), a token assigned or claimed, a claim refused, and an
  // unassigned token removed. `common/oath_tokens.ts` writes all four.
  { action: 'oath-token.import', category: 'directory',
    label: 'A vendor\'s PSKC seed file was imported, or refused' },
  { action: 'oath-token.assign', category: 'directory',
    label: 'An imported OATH token was assigned to, or claimed by, a person' },
  { action: 'oath-token.name-maker', category: 'directory',
    label: 'The maker of an imported OATH token was named by an ' +
           'administrator' },
  { action: 'oath-token.claim', category: 'directory',
    label: 'A person\'s claim of an imported OATH token was refused' },
  { action: 'oath-token.remove', category: 'directory',
    label: 'An unassigned OATH token was removed from the inventory' },
  { action: 'oath-token.retire', category: 'directory',
    label: 'An assigned OATH token was retired because it was ' +
           'removed from its holder\'s entry' },
  // THE YUBIKEY OTP INVENTORY (#1955 P5). `common/yubiotp_store.ts` writes
  // each of these.
  { action: 'yubiotp.import', category: 'directory',
    label: 'A YubiKey OTP CSV was imported, or refused' },
  { action: 'yubiotp.assign', category: 'directory',
    label: 'An imported YubiKey OTP was assigned to a person' },
  { action: 'yubiotp.claim', category: 'directory',
    label: 'A person claimed an imported YubiKey OTP, or the claim was ' +
           'refused' },
  { action: 'yubiotp.remove', category: 'directory',
    label: 'An unassigned YubiKey OTP was removed from the inventory' },
  { action: 'yubiotp.retire', category: 'directory',
    label: 'An assigned YubiKey OTP was retired because it was ' +
           'removed from its holder\'s entry' },
  { action: 'yubiotp.client-add', category: 'directory',
    label: 'A YK-VAL client was created' },
  { action: 'yubiotp.client-remove', category: 'directory',
    label: 'A YK-VAL client was removed' },
  // EVERY YK-VAL VERIFY (the #1955 review), `authn/ykval.ts`: the client,
  // the OTP's public identity and the status, with the code of a refusal.
  { action: 'ykval.verify', category: 'authentication',
    label: 'A YK-VAL client asked whether a YubiKey OTP is good' },
  // AN ESCROWED PIV KEY RECOVERED (#1955 P2, D7), by its holder or by an
  // administrator the access-control policy let; a refusal is the same row
  // with its code. `common/piv_enrolment.ts` writes it.
  { action: 'piv-escrow.recover', category: 'directory',
    label: 'An escrowed PIV key-management key was recovered' },
  // A PERSON'S OpenPGP KEY AND MAIL ENCRYPTION (#1955 P6), all seven
  // written by `common/openpgp_keys.ts`.
  { action: 'openpgp.challenge', category: 'directory',
    label: 'An OpenPGP key registration challenge was issued' },
  { action: 'openpgp.key-registered', category: 'directory',
    label: 'An OpenPGP key was registered on a proof of possession' },
  { action: 'openpgp.key-refused', category: 'directory',
    label: 'An OpenPGP key was not registered' },
  { action: 'openpgp.key-attested', category: 'directory',
    label: 'A device\'s attestation of an OpenPGP key was recorded' },
  { action: 'openpgp.key-removed', category: 'directory',
    label: 'An OpenPGP key was removed' },
  { action: 'openpgp.publication', category: 'directory',
    label: 'An OpenPGP key was published in, or withdrawn from, the Web Key ' +
           'Directory' },
  { action: 'openpgp.mail-encryption', category: 'directory',
    label: 'How mail to a person is encrypted was changed' },
  { action: 'openpgp.smime-certificate', category: 'directory',
    label: 'A person\'s S/MIME certificate was set or removed' },
  // AN ML-KEM S/MIME CERTIFICATE THIS REALM ISSUES (#2220), on a proof of
  // possession `common/openpgp_keys.ts` asks for: the challenge, and an
  // answer that did not match. The issuance itself is the enrollment's row
  // and `openpgp.smime-certificate`'s.
  { action: 'openpgp.smime-kem-challenge', category: 'directory',
    label: 'An ML-KEM S/MIME proof-of-possession challenge was issued' },
  { action: 'openpgp.smime-kem-refused', category: 'directory',
    label: 'An ML-KEM S/MIME certificate was not issued' },
  // THE CLASSICAL OpenPGP KEY KEPT BESIDE A POST-QUANTUM ONE (#2009 P2),
  // written by `common/openpgp_keys.ts`.
  { action: 'openpgp.classical-kept', category: 'directory',
    label: 'A classical OpenPGP key was kept beside the post-quantum key ' +
           'that replaced it' },
  { action: 'openpgp.classical-retired', category: 'directory',
    label: 'A kept classical OpenPGP key was removed' },
  // THE PIV RE-ISSUE POST-LOGIN ACTIVITY (#2009 P3), written by
  // `common/post_login_piv.ts`.
  { action: 'piv.reissued', category: 'directory',
    label: 'A PIV certificate was re-issued after signing in' },
  { action: 'piv.superseded', category: 'directory',
    label: 'A PIV certificate was revoked once its replacement signed in' },
  { action: 'device.key-add', category: 'directory',
    label: 'A key was added to a device' },
  { action: 'device.key-remove', category: 'directory',
    label: 'A key was removed from a device' },
  { action: 'device.compliance', category: 'directory',
    label: 'A device\'s compliance was set' },
  { action: 'device.enrol.refused', category: 'authentication',
    label: 'A device key with no verified attestation was refused' },
  { action: 'user.create', category: 'directory', label: 'A user was created' },
  { action: 'user.delete', category: 'directory', label: 'A user was deleted' },
  { action: 'user.update', category: 'directory', label: 'A user was updated' },
  { action: 'user.rename', category: 'directory', label: 'A user was renamed' },
  // A person's LDIF file an administrator took away or brought in
  // (2026-11-14, `ldap/person_ldif.ts`). The row says whether credential
  // material went with it, and never a value.
  { action: 'user.export', category: 'directory',
    label: 'A user was exported to an LDIF file' },
  { action: 'user.import', category: 'directory',
    label: 'A user was imported from an LDIF file' },
  // SELF-REGISTRATION (#1395). Beside user.create, which the directory
  // still writes. The ceremony's own rows are these.
  { action: 'registration.create', category: 'directory',
    label: 'A person registered themselves' },
  { action: 'registration.collision', category: 'directory',
    label: 'A registration collided with an existing person' },
  { action: 'registration.refuse', category: 'directory',
    label: 'A registration was refused' },
  { action: 'registration.verify', category: 'directory',
    label: 'A registration\'s mail proof advanced its status' },
  { action: 'registration.approve', category: 'directory',
    label: 'An administrator approved a registration' },
  { action: 'registration.reject', category: 'directory',
    label: 'An administrator rejected a registration' },
  { action: 'registration.expire', category: 'directory',
    label: 'An incomplete registration expired' },
  { action: 'registration.delete-request', category: 'directory',
    label: 'A person asked for their account to be deleted' },
  { action: 'registration.delete', category: 'directory',
    label: 'A registration was deleted after its retention' },
  { action: 'registration.link', category: 'directory',
    label: 'A registration linked a provider subject' },
  { action: 'registration.unlink', category: 'directory',
    label: 'A registration link or mechanism was removed' },
  { action: 'registration.export', category: 'directory',
    label: 'A person exported their registration record' },
  { action: 'registration.consent', category: 'directory',
    label: 'A registration recorded consent' },
  // A MASKED VALUE SHOWN ON THE CONSOLE (ASVS 5.0.0 14.2.6,
  // `common/sensitive_values.ts`): who pressed Show, on which entry, for
  // which attribute — never the value. Not written for the administrator's
  // own entry, nor for anything the portal reveals: a person reading their
  // own data is not an access to somebody else's.
  { action: 'directory.value-revealed', category: 'directory',
    label: 'Show was pressed on a masked value of somebody\'s entry in ' +
           'the console' },
  // A PERSON'S HOME MOVED TO ANOTHER CELL (#98): an administrator's act, one
  // row at the cell that held them, naming the cell they went to.
  { action: 'cells.rehome', category: 'directory',
    label: 'A person was moved to another cell' },
  { action: 'user.query', category: 'directory',
    label: 'A search returned at least one user' },
  { action: 'group.create', category: 'directory',
    label: 'A group was created' },
  { action: 'group.delete', category: 'directory',
    label: 'A group was deleted' },
  { action: 'group.update', category: 'directory',
    label: 'A group was updated' },
  { action: 'group.rename', category: 'directory',
    label: 'A group was renamed' },
  { action: 'entry.create', category: 'directory',
    label: 'An entry elsewhere in the tree was created' },
  { action: 'entry.delete', category: 'directory',
    label: 'An entry elsewhere in the tree was deleted' },
  { action: 'entry.update', category: 'directory',
    label: 'An entry elsewhere in the tree was updated' },
  { action: 'entry.rename', category: 'directory',
    label: 'An entry elsewhere in the tree was renamed' },
  { action: 'directory.search', category: 'directory',
    label: 'A search that returned no user' },
  { action: 'directory.compare', category: 'directory',
    label: 'An attribute value was compared' },
  { action: 'directory.bind', category: 'directory', label: 'A bind' },
  // THE END OF A BOUND CONNECTION, LDAP's SESSION (#2603): the client's
  // Unbind, or the connection closing without one, `detail.reason` saying
  // how. Only a connection bound as somebody; ldap_server.js's
  // `recordConnectionEnd()` argues both.
  { action: 'directory.unbind', category: 'directory',
    label: 'A bound connection ended with an Unbind' },
  { action: 'directory.disconnect', category: 'directory',
    label: 'A bound connection closed without an Unbind' },
  // WHAT THE memberOf UPGRADE DROPPED (#1622, rcbj's decision of
  // 2026-12-19): one row per value an entry wrote for itself in its own
  // memberOf that the group's member list did not back, naming the entry
  // (the target, and `detail.entry`) and the group (`detail.group`), so an
  // administrator can add back a membership that was real. Written once per
  // realm, by `ldap/back_links.ts`'s first repair.
  { action: 'directory.memberof-dropped', category: 'directory',
    label: 'The memberOf upgrade dropped a value an entry had written for ' +
           'itself that its group did not list' },

  // Two rather than one, because "this application exists" and "this
  // application did something again" are different facts and a reader filtering
  // for the first does not want the second. An unchanged repeat writes NEITHER:
  // every token request would otherwise produce a row saying nothing happened.
  { action: 'application.create', category: 'application',
    label: 'An application was seen for the first time' },
  { action: 'application.secret-revealed', category: 'application',
    label: 'A credential of an application was revealed to an administrator' },
  // #546: the LDIF file an administrator took away or brought in. The row
  // says whether credential material went with it, and never a value.
  { action: 'application.export', category: 'application',
    label: 'An application was exported to an LDIF file' },
  { action: 'application.import', category: 'application',
    label: 'An application was imported from an LDIF file' },
  { action: 'application.add-owner', category: 'application',
    label: 'An owner was added to an application' },
  { action: 'application.remove-owner', category: 'application',
    label: 'An owner was taken off an application' },
  { action: 'application.update', category: 'application',
    label: 'An application recorded something new' },
  // Only ever from the console or the management API: no protocol path deletes
  // an application, because a protocol only ever learns that one EXISTS.
  // ---------------------------------------------------------------------------
  // CONSENT, filed under Applications rather than under a category of its own.
  //
  // A row here is about what one PERSON allowed one APPLICATION to ask for, and
  // the three rows above it are the only other place in this log where an
  // application is the subject rather than the channel. A category of its own
  // would have been one more filter to read and would have separated "webapp1
  // was created" from "alice let webapp1 read her profile", which are the two
  // halves of the same question somebody arrives at this page with.
  //
  // The GLOBAL half — `oauthGlobalConsent` on an application's entry — writes
  // no row of its own: it goes through `applications.updateApplication()` like
  // every other attribute and is recorded as `application.update`, naming the
  // attribute. That is deliberate rather than an omission; a second row for one
  // write would make the count on /admin/metrics wrong.
  { action: 'consent.grant', category: 'application',
    label: 'A person consented an application\'s scopes' },
  { action: 'consent.deny', category: 'application',
    label: 'A person refused an application\'s scopes' },
  { action: 'consent.revoke', category: 'application',
    label: 'A recorded consent was taken back' },

  { action: 'application.delete', category: 'application',
    label: 'An application was deleted from the registry' },
  // OpenID Federation client registration (#134): an application that came
  // to exist because a Trust Anchor vouched for it, and one that tried.
  { action: 'oidfed.registered', category: 'application',
    label: 'A relying party was registered through an OpenID Federation' },
  { action: 'oidfed.registration-refused', category: 'application',
    label: 'A registration through an OpenID Federation was refused' },

  { action: 'admin.view', category: 'admin',
    label: 'A console page was viewed' },
  { action: 'admin.change', category: 'admin',
    label: 'A console form was posted' },
  { action: 'admin.config-dump', category: 'admin',
    label: 'The configuration was exported' },
  // The SUBSTANCE of a claim-set change, as against the HTTP row that says a
  // form was posted to /admin/claims or /admin/saml-attributes — one row shape
  // for both, because there is one store behind the two pages. Both are
  // recorded and they answer
  // different questions: `admin.change` says somebody was at that page at that
  // moment, this says what the five claim sets now contain. The second matters
  // more than it looks — a custom claim reaches every access token, ID Token
  // and SAML assertion issued from then on, so "when did this token start
  // carrying that?" is a question the HTTP row cannot answer and this one can.
  { action: 'claims.change', category: 'admin',
    label: 'A token or assertion claim set was changed' },

  // THE SUBSTANCE OF A ROLE CHANGE, and it is here for the reason
  // `claims.change` is: the `admin.change` row above says somebody posted a
  // form to /admin/rbac at that moment, and this says WHO NOW HOLDS WHAT. They
  // answer different questions and the second is the one asked afterwards —
  // "when did alice get write access to this console, and who gave it to her"
  // is not answerable from an HTTP row.
  //
  // It is written by the four doors onto the roster and not only by the
  // console: the RBAC screen, POST /admin-api/rbac, and — because the roles ARE
  // three ordinary directory groups — an ldapmodify or a SCIM PATCH, which also
  // write a `group.update` row of their own through the directory funnel. One
  // act, two rows, at two layers: the same shape as everything else here, and
  // the page above says so.
  //
  // NO CREDENTIAL IS IN THE ROW, which on this action is nearly free: a role
  // grant has no secret in it at all. The name granted IS recorded, because a
  // username is a name and not a secret and an audit row that would not say who
  // was made an administrator would be worth nothing.
  { action: 'admin.role.change', category: 'admin',
    label: 'An admin console role was granted or taken away' },
  // THE BOOTSTRAP ADMINISTRATOR (2026-09-13): seeded at startup with its roles,
  // and its first console sign-in, which ends the window in which every
  // signed-in person may use the console. `detail.event` says which.
  { action: 'admin.console.bootstrap', category: 'admin',
    label: 'The bootstrap administrator was seeded, or first signed in to ' +
           'the console' },

  // CLEARING SOMEBODY ELSE'S SECOND FACTOR (2026-09-10). `admin` rather than
  // `authentication`, which is the distinction the portal rows above establish:
  // there the actor and the target are the same person, and here an operator is
  // acting on somebody else's account.
  //
  // **THIS IS A SECURITY DOWNGRADE PERFORMED BY A THIRD PARTY**, which is the
  // one shape of act an audit log exists for. It is also the ONLY way back for
  // somebody who has lost their authenticator, so it is expected traffic rather
  // than an anomaly — the row says who cleared whose, and it is the pairing of
  // those two names over time that is worth reading.
  // AN ADMINISTRATOR SET A PERSON'S ADDRESS (#64): verified, because an
  // administrator is a trusted source.
  { action: 'admin.mail.set', category: 'admin',
    label: 'A person\'s address was set by an administrator' },
  // Sign-in names (#644). The address is absent from the detail.
  { action: 'admin.pseudonym.set', category: 'admin',
    label: 'A person\'s sign-in names were changed by an administrator' },
  // A language of a name, address, profile or website (#1328). The value
  // is absent from the detail.
  { action: 'admin.localized-claims.set', category: 'admin',
    label: 'A person\'s language of a claim was changed by an ' +
           'administrator' },
  { action: 'admin.mfa.totp.cleared', category: 'admin',
    label: 'An operator cleared somebody\'s authenticator app' },
  { action: 'admin.mfa.hotp.cleared', category: 'admin',
    label: 'An operator cleared somebody\'s one-time code token' },
  { action: 'admin.mfa.yubiotp.cleared', category: 'admin',
    label: 'An operator cleared somebody\'s YubiKey OTP' },
  { action: 'admin.mfa.key.cleared', category: 'admin',
    label: 'An operator removed somebody\'s security key' },
  { action: 'admin.mfa.key.renamed', category: 'admin',
    label: 'An operator renamed somebody\'s passkey' },
  // #1955 P7: a legacy U2F credential imported by value.
  { action: 'admin.mfa.key.imported', category: 'admin',
    label: 'An operator imported a U2F security key for somebody' },
  // THE PASSWORD AND SECOND-FACTOR CONTROLS ON A PERSON'S PAGE (2026-09-13),
  // each one ACT with who performed it. The sessions a reset's sign-out ends
  // write their own `session.end` rows, so these do not count them again.
  { action: 'admin.security.setting', category: 'admin',
    label: 'A setting only a Security Administrator changes was changed' },
  { action: 'admin.password.reset', category: 'admin',
    label: 'An operator reset somebody\'s password' },
  { action: 'admin.password.reset-link', category: 'admin',
    label: 'An operator issued somebody a password reset link' },
  { action: 'admin.mfa.primary-keys.removed', category: 'admin',
    label: 'An operator disabled somebody\'s passwordless sign-in' },
  { action: 'admin.mfa.disabled', category: 'admin',
    label: 'An operator removed every second factor somebody held' },
  { action: 'admin.mfa.required', category: 'admin',
    label: 'An operator required a second factor of somebody' },
  { action: 'admin.mfa.unrequired', category: 'admin',
    label: 'An operator stopped requiring a second factor of somebody' },
  // WHO MAY ACT FOR A PERSON (#108): the two person-side delegation flags,
  // from /admin/users (the operator) and /portal/delegate (the person).
  { action: 'admin.delegation.not-delegated', category: 'admin',
    label: 'An operator marked somebody as one who cannot be delegated, or ' +
           'cleared it' },
  { action: 'admin.delegation.may-act', category: 'admin',
    label: 'An operator named or cleared the party who may act for somebody' },
  { action: 'admin.delegation.semantics', category: 'admin',
    label: 'An operator set the delegation semantics a person allows, or ' +
           'their default (#186)' },
  { action: 'portal.delegation.may-act', category: 'authentication',
    label: 'A person named or cleared the party who may act for them' },
  // THE PERSON SEARCH ON /portal/delegate: a search by uid among the realm's
  // native people for the party to name, answered, refused or failed.
  { action: 'portal.delegation.search', category: 'authentication',
    label: 'A person searched for someone who may act for them' },

  // A PASSWORD POLICY PROFILE WAS SAVED OR PUT BACK (2026-09-12). The SUBSTANCE
  // of the change, for `claims.change`'s reason: the `admin.change` row says a
  // form was posted to /admin/policies, and this says what every password set
  // from then on must look like. The values are recorded — they are numbers
  // and booleans, not secrets — because "when did the minimum length drop to
  // eight, and who dropped it" is the question this row exists to answer.
  { action: 'admin.password-policy.change', category: 'admin',
    label: 'A password policy profile was changed' },

  // A REALM'S POLICIES LEFT IT, OR ARRIVED (#1713): exported as a signed
  // document, imported from one, and the yes that trusted another realm's
  // signer. The import's detail names each profile written and each refused.
  { action: 'admin.policies.export', category: 'admin',
    label: 'A realm\'s policies were exported, signed' },
  { action: 'admin.policies.import', category: 'admin',
    label: 'A signed policy export was imported' },
  { action: 'admin.policies.trust-signer', category: 'admin',
    label: 'Another realm\'s policy export signer was trusted' },

  // AN AUTHENTICATION POLICY PROFILE WAS SAVED OR PUT BACK (#64), for the row
  // above's reason: which ways in a realm accepts, before and after.
  { action: 'admin.authn-policy.change', category: 'admin',
    label: 'An authentication policy profile was changed' },

  // A LOCALE POLICY PROFILE WAS SAVED OR PUT BACK (#539): a realm's default
  // language, whether a new person is given it, and a named profile's
  // applications.
  { action: 'admin.locale-policy.change', category: 'admin',
    label: 'A locale policy profile was changed' },

  // A POST-LOGIN ACTIVITY POLICY PROFILE WAS SAVED OR PUT BACK (#1096): what
  // a realm asks people after they sign in, and which groups it reaches.
  { action: 'admin.post-login-policy.change', category: 'admin',
    label: 'A post-login activity policy profile was changed' },

  // AN AGENT APPROVAL POLICY PROFILE WAS SAVED OR PUT BACK (#3028).
  // A PERSON WAS ASKED, SKIPPED, OR DID A POST-LOGIN ACTIVITY (#1096). The
  // activity, the role and the outcome; never a credential.
  { action: 'authn.post-login.asked', category: 'authentication',
    label: 'A person was asked to do a post-login activity' },
  { action: 'authn.post-login.skipped', category: 'authentication',
    label: 'A person skipped a post-login activity' },
  { action: 'authn.post-login.done', category: 'authentication',
    label: 'A person did a post-login activity' },
  { action: 'authn.post-login.held', category: 'authentication',
    label: 'A sign-in was held: a post-login activity is overdue' },
  // A POST-LOGIN ACTIVITY WAS STARTED, PAUSED, RESUMED OR ENDED (#1111,
  // #1123), with the act in the detail; and ONE ROW PER STARTED ACTIVITY PER
  // RUN of its job, the counts of the run — never a row per person mailed.
  { action: 'admin.post-login-activity.change', category: 'admin',
    label: 'A post-login activity was started, paused, resumed or ended' },
  { action: 'authn.post-login.activity-run', category: 'authentication',
    label: 'A started post-login activity mailed its reminders' },
  // A DEVICE THAT COULD NOT MAKE THE ML-DSA PASSKEY (#1105): the browser's
  // error name and its user agent, so the move's stalls can be found.
  { action: 'authn.post-login.unsupported', category: 'authentication',
    label: 'A device could not make the passkey a post-login activity ' +
           'asked for' },
  // A PASSKEY ROW A LATER REGISTRATION MAY HAVE REPLACED ON ITS
  // AUTHENTICATOR (#1101): same user handle, same AAGUID. A marker, never a
  // deletion.
  { action: 'webauthn.key.possibly-replaced', category: 'authentication',
    label: 'A passkey may have been replaced on its authenticator' },

  // A PERSON'S EMAILED SECOND FACTOR WAS TURNED ON OR OFF (#64): by them on
  // /portal/mfa, by an administrator, or by this service at the failure
  // limit. The kind, never a code.
  { action: 'authn.mail-factor.change', category: 'authentication',
    label: 'An emailed second factor was turned on or off' },
  // AN EMAILED CODE OR LINK WAS SENT, AND ONE WAS REFUSED OR ACCEPTED (#64).
  // The step and the outcome, never the secret.
  { action: 'authn.mail-factor.sent', category: 'authentication',
    label: 'An emailed sign-in code or link was sent' },
  { action: 'authn.mail-factor.accepted', category: 'authentication',
    label: 'An emailed sign-in code or link was accepted' },
  { action: 'authn.mail-factor.refused', category: 'authentication',
    label: 'An emailed sign-in code or link was refused' },

  // A CLIENT-CERTIFICATE TRUST ANCHOR WAS ADDED OR REMOVED (2026-09-12),
  // through /admin/tls/trust or /admin-api/tls/trust. The SUBSTANCE, for
  // `claims.change`'s reason: the `admin.change` / `api.change` row says a form
  // or an operation was used, and this says whose certificates this service
  // believes from then on — the subject and the fingerprint, which are public.
  // (The open `POST /tls/trust`, which wrote no row, was deleted by #597:
  // every truststore change is one of these.)
  { action: 'admin.truststore.change', category: 'admin',
    label: 'A client-certificate trust anchor was added or removed' },
  // #1360. A signer anchor decides whose signature this realm believes, and a
  // paranoid row decides what it asks of a certificate, so both are recorded.
  { action: 'admin.pki.trust.change', category: 'admin',
    label: 'The signer truststore or a paranoid PKI setting was changed' },
  // #2118. A named truststore decides whose certificates every use case that
  // names it believes, and an assignment decides which stores a use case
  // trusts; the row carries the names and fingerprints, never a certificate.
  { action: 'admin.pki.truststore.change', category: 'admin',
    label: 'A named truststore or a use case\'s truststore assignment was ' +
      'changed' },

  // STORED KERBEROS KEYS (2026-09-12). A person's keys DERIVED from a password
  // that was just set or verified is an `authentication` row, for the portal
  // rows' reason above: it is a credential coming into existence on that
  // person's own account. The three SERVICE PRINCIPAL rows and the CLEAR are
  // an operator acting on something that is not theirs, so they are `admin`.
  // **No row carries a key, a keytab or a password** — the kvno and the
  // enctypes are what is recorded, which is what somebody reading a KRB-ERROR
  // about a key version needs and all that anybody else should be given.
  { action: 'krb5.keys.derived', category: 'authentication',
    label: 'A person\'s Kerberos keys were derived from their password' },
  // A TICKET THAT CROSSED A KERBEROS TRUST WAS SID-FILTERED (#430, rcbj's
  // decision of 2026-10-19): one row per ticket whose PAC the filter changed,
  // naming the trust, the principal and the SIDs removed or added — written
  // by `kerberos/krb5_trusts.ts`'s sidFilter() in place of an info line.
  { action: 'krb5.trust.sid-filtered', category: 'authentication',
    label: 'A ticket that crossed a Kerberos trust was SID-filtered' },
  { action: 'admin.krb5.keys.cleared', category: 'admin',
    label: 'An operator cleared somebody\'s Kerberos keys' },
  { action: 'admin.krb5.service.created', category: 'admin',
    label: 'A Kerberos service principal was created with a random key' },
  { action: 'admin.krb5.service.rotated', category: 'admin',
    label: 'A Kerberos service principal\'s key was rotated' },
  { action: 'admin.krb5.service.deleted', category: 'admin',
    label: 'A Kerberos service principal\'s stored key was deleted' },
  { action: 'admin.krb5.previous.dropped', category: 'admin',
    label: 'An operator dropped the previous Kerberos key versions a person ' +
           'or a service principal was still keeping' },

  { action: 'api.read', category: 'api', label: 'A management API read' },
  { action: 'api.change', category: 'api', label: 'A management API write' },

  { action: 'protocol.call', category: 'protocol',
    label: 'A protocol endpoint was called' },
  // RFC 7009 (#102, 2026-09-22): the funnel's row for /oauth2/revoke says a
  // request was answered, and cannot say WHICH client revoked WHOSE token —
  // which is the question an operator reading a revocation, or a refused one,
  // is asking.
  { action: 'oauth.token.revoke', category: 'protocol',
    label: 'A client revoked an OAuth 2.0 token at /oauth2/revoke, or was ' +
           'refused another client\'s' },
  // A REFUSAL OR FAILURE ON A SOCKET THAT IS NOT HTTP — a KRB-ERROR on port 88,
  // a gRPC status on the SPIRE Server API — or inside an HTTP request where the
  // funnel's own row cannot say which condition it was. It always carries an
  // error code, which is what it exists to hold.
  { action: 'protocol.failure', category: 'protocol',
    label: 'A protocol operation was refused or failed' },
  { action: 'service.failure', category: 'service',
    label: 'Something this service does on its own failed' },

  // SPIFFE. Nine actions, and the split between them is the same one the
  // application rows draw: what was CONFIGURED, what HAPPENED, and what was
  // ISSUED. `spiffe.svid.issue` is by far the noisiest — a workload refetches
  // its SVID as often as it likes — which is why it is one action rather than
  // one per SVID format: a reader filtering for it wants "identities were
  // handed out", not a breakdown.
  //
  // NO SVID IS EVER RECORDED IN A ROW, only the SPIFFE ID it named. A JWT-SVID
  // is a bearer credential and an X509-SVID is delivered WITH ITS PRIVATE KEY,
  // so this is the sharpest case in the service of the no-credential rule at
  // the top of this file.
  { action: 'spiffe.svid.issue', category: 'spiffe',
    label: 'An SVID was issued' },
  { action: 'spiffe.svid.validate', category: 'spiffe',
    label: 'A JWT-SVID was validated' },
  { action: 'spiffe.entry.create', category: 'spiffe',
    label: 'A registration entry was created' },
  { action: 'spiffe.entry.update', category: 'spiffe',
    label: 'A registration entry was changed' },
  { action: 'spiffe.entry.delete', category: 'spiffe',
    label: 'A registration entry was deleted' },
  { action: 'agent.lifecycle', category: 'admin',
    label: 'An AI agent was registered or its lifecycle changed' },
  { action: 'agent.reassign', category: 'admin',
    label: 'An AI agent was given another owner or sponsor' },
  { action: 'agent.update', category: 'admin',
    label: 'An AI agent\'s description, purpose, expiry or ' +
           'capabilities changed' },
  { action: 'agent.operators', category: 'admin',
    label: 'An AI agent\'s operators changed' },
  { action: 'agent.decisions.dropped', category: 'admin',
    label: 'Decisions about agents were removed before their time' },
  { action: 'agent.review', category: 'admin',
    label: 'An agent and its delegations were reviewed' },
  { action: 'agent.supervision', category: 'admin',
    label: 'An Agent Supervisor acted' },
  { action: 'agent.review.due', category: 'admin',
    label: 'The review of an agent is due' },
  { action: 'agent.accountability.signed', category: 'admin',
    label: 'The accountability record of the agents was signed' },
  { action: 'agent.drill', category: 'admin',
    label: 'A shutdown drill was run on an agent' },
  { action: 'agent.paused', category: 'admin',
    label: 'A pause rule stopped an agent' },
  { action: 'agent.sponsor.offer', category: 'admin',
    label: 'A person was asked to sponsor an AI agent whose sponsor left, ' +
           'or nobody could be' },
  { action: 'agent.sponsor.answer', category: 'admin',
    label: 'A person accepted or declined to sponsor an AI agent' },
  { action: 'agent.credential', category: 'admin',
    label: 'An AI agent\'s credential was issued, rotated or ' +
           'changed' },
  { action: 'agent.register', category: 'admin',
    label: 'An AI agent registered itself and waits to be activated' },
  { action: 'agent.attestation', category: 'admin',
    label: 'A workload attestation was recorded for an AI agent' },
  { action: 'agent.risk.assessed', category: 'admin',
    label: 'The risk of an AI agent was assessed' },
  { action: 'agent.risk.compromised', category: 'admin',
    label: 'An AI agent was marked as compromised' },
  { action: 'agent.risk.cleared', category: 'admin',
    label: 'The compromise mark of an AI agent was taken off' },
  { action: 'agent.evidence.offered', category: 'admin',
    label: 'A workload-evidence link was mailed to a person' },
  { action: 'agent.delegation.cascaded', category: 'admin',
    label: 'A delegation was suspended or revoked with ' +
           'its agent or its sponsor' },
  { action: 'agent.platform', category: 'admin',
    label: 'An agent platform\'s registration was changed' },
  { action: 'agent.workload', category: 'admin',
    label: 'An AI agent presented its workload identity' },
  { action: 'agent.workload.refused', category: 'admin',
    label: 'A workload identity an AI agent presented ' +
           'was refused' },
  { action: 'agent.administration.refused', category: 'admin',
    label: 'A write to the agent register was refused' },
  { action: 'delegation.administration.refused', category: 'admin',
    label: 'A write to an agent delegation was refused' },
  { action: 'delegation.grant', category: 'admin',
    label: 'An agent delegation was granted' },
  { action: 'delegation.suspend', category: 'admin',
    label: 'An agent delegation was suspended' },
  { action: 'delegation.resume', category: 'admin',
    label: 'An agent delegation was resumed' },
  { action: 'delegation.sponsor', category: 'admin',
    label: 'Another person became the sponsor of an agent delegation' },
  { action: 'delegation.narrow', category: 'admin',
    label: 'A review narrowed an agent delegation' },
  { action: 'delegation.complete', category: 'admin',
    label: 'The operations of an agent delegation were listed' },
  { action: 'delegation.revoke', category: 'admin',
    label: 'An agent delegation was revoked' },
  { action: 'agent.session.opened', category: 'admin',
    label: 'An agent execution session was opened' },
  { action: 'agent.session.terminated', category: 'admin',
    label: 'An agent execution session was terminated' },
  { action: 'agent.continuation.ended', category: 'admin',
    label: 'Work that agents carry on was ended' },
  { action: 'agent.continuation.revoked', category: 'admin',
    label: 'A step of work that agents carry on was revoked' },
  { action: 'agent.host.created', category: 'admin',
    label: 'An agent host was created' },
  { action: 'agent.host.updated', category: 'admin',
    label: 'An agent host was changed' },
  { action: 'agent.host.deleted', category: 'admin',
    label: 'An agent host was deleted' },
  { action: 'agent.host.session-ended', category: 'admin',
    label: 'An agent host session was ended' },
  { action: 'agent.hold.placed', category: 'admin',
    label: 'An agent was held on a host' },
  { action: 'agent.hold.restored', category: 'admin',
    label: 'An agent hold was lifted' },
  // THE SCHEMAS ON AN AGENT'S ENTRY (#3267).
  { action: 'agent.schema.registered', category: 'admin',
    label: 'Versions of an agent\'s schemas were stored' },
  { action: 'agent.schema.refused', category: 'admin',
    label: 'Versions of an agent\'s schemas were not stored' },
  { action: 'agent.schema.checked', category: 'authentication',
    label: 'An agent\'s transaction was checked with its schemas' },
  { action: 'agent.schema.warned', category: 'authentication',
    label: 'An agent\'s transaction did not say why, which was recorded' },
  { action: 'agent.approval.requested', category: 'authentication',
    label: 'An agent asked a person to approve a transaction' },
  { action: 'agent.approval.escalated', category: 'authentication',
    label: 'An unanswered agent transaction was put to a group' },
  { action: 'agent.approval.approved', category: 'authentication',
    label: 'A person approved an agent\'s transaction' },
  { action: 'agent.approval.denied', category: 'authentication',
    label: 'A person denied an agent\'s transaction' },
  { action: 'agent.approval.cancelled', category: 'authentication',
    label: 'A person withdrew an approval before it was spent' },
  { action: 'agent.approval.expired', category: 'authentication',
    label: 'Nobody answered an agent\'s transaction in time' },
  { action: 'agent.approval.spent', category: 'authentication',
    label: 'An approval was spent on an agent\'s token' },
  { action: 'agent.notice.failed', category: 'admin',
    label: 'Somebody was not told about an agent hold' },
  { action: 'agent.standing.granted', category: 'authentication',
    label: 'A person let an agent repeat an action' },
  { action: 'agent.standing.ended', category: 'authentication',
    label: 'A standing approval ended' },
  { action: 'agent.standing.revoked', category: 'authentication',
    label: 'A standing approval was revoked' },
  { action: 'agent.standing.restored', category: 'authentication',
    label: 'A standing approval was restored after a review' },
  { action: 'agent.standing.shortened', category: 'authentication',
    label: 'The schedule of a standing approval was shortened' },
  { action: 'agent.kaif.provisioned', category: 'authentication',
    label: 'A KAIF delegation grant was issued' },
  { action: 'agent.kaif.issued', category: 'authentication',
    label: 'A KAIF access token was issued' },
  { action: 'agent.kaif.revoked', category: 'authentication',
    label: 'A KAIF grant or access token was revoked' },
  { action: 'agent.transaction-token.issued', category: 'authentication',
    label: 'A Transaction Token was issued' },
  { action: 'agent.transaction-token.replaced', category: 'authentication',
    label: 'A Transaction Token was replaced' },
  { action: 'agent.identity-assertion.issued', category: 'authentication',
    label: 'An identity assertion was issued' },
  { action: 'agent.identity-assertion.accepted', category: 'authentication',
    label: 'An identity assertion was accepted' },
  { action: 'agent.session.administration.refused', category: 'admin',
    label: 'A write to an agent session was refused' },
  { action: 'agent.host.administration.refused', category: 'admin',
    label: 'A write to an agent host was refused' },
  { action: 'agent.hold.administration.refused', category: 'admin',
    label: 'A write to an agent hold was refused' },
  { action: 'agent.risk.administration.refused', category: 'admin',
    label: 'A write to the risk of an agent was refused' },
  // THE TWO SEARCHES BEHIND THE PORTAL'S AGENT FORMS (#3322): answered,
  // refused or failed, as `portal.delegation.search` is.
  { action: 'agent.people.search', category: 'authentication',
    label: 'A person searched for somebody to name on an agent page' },
  { action: 'agent.groups.search', category: 'authentication',
    label: 'A person searched for a group to ask in their place' },
  { action: 'spiffe.agent.create', category: 'spiffe',
    label: 'An agent attested for the first time' },
  { action: 'spiffe.agent.attest', category: 'spiffe',
    label: 'An agent attested again' },
  { action: 'spiffe.agent.ban', category: 'spiffe',
    label: 'An agent was banned' },
  { action: 'spiffe.agent.unban', category: 'spiffe',
    label: 'An agent was unbanned' },
  { action: 'spiffe.agent.delete', category: 'spiffe',
    label: 'An agent was deleted' },
  { action: 'spiffe.bundle.read', category: 'spiffe',
    label: 'The trust bundle was fetched' },
  { action: 'spiffe.bundle.change', category: 'spiffe',
    label:
      'An authority was rotated, or a federated bundle was set or removed' },
  // The one SPIFFE row that records a REFUSAL rather than something happening.
  // It is here rather than folded into `protocol.call` because the question it
  // answers is different: "why could my agent not list entries" is asked of the
  // caller and the method together, and a row saying only that a call was made
  // and failed sends somebody to the client's logs for an answer this service
  // has. The identity refused IS recorded — a SPIFFE ID is a name and not a
  // secret — and the certificate it arrived on is not, which is the
  // no-credential rule at the top of this file holding where it would be
  // easiest to break.
  { action: 'spiffe.call.refuse', category: 'spiffe',
    label: 'A SPIRE Server API call was refused for who was calling' },

  // THE SHARED SIGNALS ROWS. Five are about the STREAM — the configuration
  // that decides what will be delivered to whom — and three are about an
  // EVENT actually moving, which is the half nothing else in this service
  // has: `ssf.event.transmit` and `ssf.event.refused` are the same push seen
  // from the two ends, and a receiver's refusal is a fact only the
  // transmitter can record.
  // CONDITIONAL ACCESS (#1396). The decision is a protocol fact about an
  // issuance. The administrator's acts are `admin`, with the token's
  // caller as the actor, as every other management change is.
  { action: 'conditional-access.decide', category: 'protocol',
    label: 'Conditional access decided an issuance' },
  { action: 'conditional-access.save', category: 'admin',
    label: 'An administrator saved a conditional access policy' },
  { action: 'conditional-access.remove', category: 'admin',
    label: 'An administrator removed a conditional access policy' },
  { action: 'conditional-access.import', category: 'admin',
    label: 'An administrator imported conditional access policies' },
  { action: 'conditional-access.simulate', category: 'admin',
    label: 'An administrator simulated a conditional access decision' },
  { action: 'conditional-access.clear', category: 'admin',
    label: 'An administrator cleared a person\'s conditional access ' +
           'restrictions and signals' },
  { action: 'xacml.decision', category: 'authorization',
    label: 'The PDP reached a decision' },
  { action: 'xacml.enforcement', category: 'authorization',
    label: 'The embedded PEP enforced a decision' },
  // AUTHZEN (#563): one row per evaluation, a batch's each with the batch id.
  { action: 'authzen.decision', category: 'authorization',
    label: 'An AuthZEN access evaluation was decided' },
  // A REMOTE PEP'S DECISIONS (#1827): the records a remote enforcement point
  // pushed to `POST /admin-api/pep-audit`, one row per decision IT made in
  // its own process. An action per kind, the first two mirroring the two
  // this service records for itself (`xacml.enforcement` and
  // `authzen.decision`), so a filter for either finds both halves; the third
  // is the reverse proxy's (#1760), which has no twin here. The row's `at` is when this
  // service RECEIVED it — the audit chain orders what this process wrote —
  // and `decidedAt` in the detail is when the PEP decided.
  { action: 'xacml.remote.enforcement', category: 'authorization',
    label: 'A remote PEP enforced a decision' },
  { action: 'authzen.remote.decision', category: 'authorization',
    label: 'A remote PEP decided an AuthZEN access evaluation' },
  { action: 'xacml.remote.proxy', category: 'authorization',
    label: 'A remote PEP\'s reverse proxy decided a request' },
  { action: 'authzen.search', category: 'authorization',
    label: 'An AuthZEN search was answered' },
  // FINE-GRAINED AUTHORIZATION (#564): one row per authorization detail an
  // enforcing application's policy decided at issuance — facts and digests,
  // never the detail's values (`xacml/fga_pep.ts`).
  { action: 'fga.decision', category: 'authorization',
    label: 'A fine-grained authorization decision was made at issuance' },
  { action: 'admin.authzen.attribute.set', category: 'admin',
    label: 'An AuthZEN attribute catalogue row was added or replaced' },
  { action: 'admin.authzen.attribute.removed', category: 'admin',
    label: 'An AuthZEN attribute catalogue row was removed' },
  { action: 'admin.authzen.scope.set', category: 'admin',
    label: 'An AuthZEN caller\'s application scope was set' },
  // ENABLING FGA GRANTS THE REALM'S REMOTE PEPS (#1210): one row per
  // holder of REMOTE_PEPS changed, and one per holder that could not be
  // (STS-FGA-0025, `authzen/authzen_admin.ts`).
  { action: 'admin.authzen.pep.granted', category: 'admin',
    label: 'A remote PEP was granted AuthZEN access to an application ' +
           'enforcing fine-grained authorization' },
  // THE ACCESS REQUEST AND APPROVAL PROFILE (#1180): one row per transition
  // of a task, and per refusal of an approver.
  { action: 'admin.authzen.callbacks.set', category: 'admin',
    label: 'An AuthZEN caller\'s access request callback URLs were set' },
  { action: 'authzen.access-request.submitted', category: 'authorization',
    label: 'An AuthZEN access request was submitted' },
  { action: 'authzen.access-request.approved', category: 'authorization',
    label: 'An AuthZEN access request was approved' },
  { action: 'authzen.access-request.denied', category: 'authorization',
    label: 'An AuthZEN access request was denied' },
  { action: 'authzen.access-request.expired', category: 'authorization',
    label: 'An AuthZEN access request expired' },
  { action: 'authzen.access-request.cancelled', category: 'authorization',
    label: 'An AuthZEN access request was cancelled' },
  { action: 'authzen.access-request.revoked', category: 'authorization',
    label: 'An AuthZEN access request\'s approval was revoked' },
  { action: 'authzen.access-request.approver-refused',
    category: 'authorization',
    label: 'The policy refused a person the decision of an AuthZEN access ' +
           'request' },
  { action: 'authzen.access-request.callback', category: 'authorization',
    label: 'An AuthZEN access request\'s callback was sent or failed' },
  // A task that could not be completed (#1202): its approval could not be
  // stored (STS-AUTHZEN-0142), or its approvers resolve to nobody but the
  // subject (STS-AUTHZEN-0143). Built from the status, like the four above.
  { action: 'authzen.access-request.failed', category: 'authorization',
    label: 'An AuthZEN access request failed' },
  // The requestable-denial store is full (STS-AUTHZEN-0144): written once,
  // and nothing new is recorded until a sweep makes room.
  { action: 'authzen.access-request.denials-full', category: 'authorization',
    label: 'The AuthZEN requestable denial store was full' },
  // TWO-PERSON APPROVAL (#2166, `admin-core/dual_control.ts`): one row per
  // transition of a held administrator act, one per refused attempt to
  // decide one, and one per act that ran because nobody else could decide it.
  { action: 'admin.dual-control.held', category: 'admin',
    label: 'An administrator act was held for a second administrator' },
  { action: 'admin.dual-control.approved', category: 'admin',
    label: 'A held administrator act was approved and run' },
  { action: 'admin.dual-control.refused', category: 'admin',
    label: 'A held administrator act was refused' },
  { action: 'admin.dual-control.withdrawn', category: 'admin',
    label: 'A held administrator act was withdrawn by its requester' },
  { action: 'admin.dual-control.expired', category: 'admin',
    label: 'A held administrator act expired undecided' },
  { action: 'admin.dual-control.failed', category: 'admin',
    label: 'A held administrator act was approved and not run' },
  { action: 'admin.dual-control.decision-refused', category: 'admin',
    label: 'Somebody was refused the decision of a held administrator act' },
  { action: 'admin.dual-control.proceeded', category: 'admin',
    label: 'A high-risk administrator act ran without a second ' +
           'administrator' },
  // THE TWO REFUSALS, AND THEY WERE MISSING FROM THIS TABLE (2026-09-06).
  //
  // `xacml.issuance.refused` has been written by `xacml_role_pep.js` since
  // that module was written and had no row here, so every one of them landed
  // in the `protocol` category — findable by name and invisible to anybody
  // filtering the audit log for AUTHORIZATION, which is the one filter
  // somebody investigating a refusal would reach for. `xacml.access.refused`
  // is new beside it: the access PEP logged its refusals at info level and
  // audited nothing at all, which `/admin/xacml/monitor` made worth fixing
  // rather than worth noting — that page counts these refusals and says the
  // reason is in this log, and for one of the two PEPs that sentence was
  // false.
  { action: 'xacml.issuance.refused', category: 'authorization',
    label: 'The issuance PEP refused to let this service mint something' },
  { action: 'xacml.access.refused', category: 'authorization',
    label: 'The access PEP refused a request to a gated surface' },
  // #226: the issuance policy PERMITTED an elevated authentication for an
  // application risk may never lock out (the console), with no second factor
  // to step up to. A permit an administrator must hear about.
  { action: 'xacml.issuance.alarm', category: 'authorization',
    label: 'The issuance PEP let an elevated risk through, with no factor ' +
           'to step up to, for an application risk may never lock out' },
  // AND TWO MORE OF THE SAME KIND. `xacml.pep.register` has been written by
  // `xacml/xacml.ts` since phase five and had no row here either, so every
  // remote PEP registration landed in `protocol` — the exact failure the
  // paragraph above describes, one endpoint along, and it survived the change
  // that fixed the other two because nothing reads these strings.
  //
  // `xacml.pip.query` is new with the HTTP Policy Information Point. It is
  // AUTHORIZATION rather than `directory`, and that is the interesting choice:
  // what it records is a read of somebody's directory entry, but the reason
  // for the read is an authorization decision happening in another process,
  // and the person who wants to find it is investigating that decision.
  { action: 'xacml.pep.register', category: 'authorization',
    label: 'A remote Policy Enforcement Point registered' },
  // A remote PEP's HTTPS listener certificate was issued (2026-09-13). The
  // row names the serial, the names and the expiry, and never the key.
  { action: 'xacml.pep.certificate', category: 'authorization',
    label: 'A remote PEP was issued an HTTPS listener certificate' },
  // A remote PEP's RFC 7523 assertion key was certified from its own
  // request (#1827's follow-up, phase 3). The row names the urn, the kid,
  // the serial and the expiry, and never the certificate or a key.
  { action: 'xacml.pep.credential', category: 'authorization',
    label: 'A remote PEP\'s assertion key was certified from its request' },
  // An embedded remote PEP bound to the application it is embedded in, or
  // unbound, by an administrator or because the application was deleted
  // (#2025). The row names the PEP and the application.
  { action: 'xacml.pep.binding', category: 'authorization',
    label: 'An embedded remote PEP was bound to its application, or unbound' },
  // A remote PEP pulled a policy scope other than the one it pulled before
  // (#2027): `repository` or `bound-application`. Written on a change only,
  // so a PEP polling every few seconds is one row, not one a poll.
  { action: 'xacml.pep.scope', category: 'authorization',
    label: 'A remote PEP began pulling another policy scope' },
  { action: 'xacml.pip.query', category: 'authorization',
    label: 'A remote PEP asked the PIP for a subject\'s attributes' },

  // GNAP (RFC 9635 + RFC 9767), 2026-09-12. In the protocol category, beside
  // `protocol.call`: every one of these is a protocol act a client or resource
  // server performed, and the person investigating one is debugging that party.
  // SAML 2.0 (2026-09-17, #37): what checking the signature on a service
  // provider's AuthnRequest, LogoutRequest or LogoutResponse found — verified,
  // failed, unsigned or no-certificate. One row per message, because the
  // outcome is the thing a person integrating a service provider is asking
  // about and the call-log row beside it cannot say it.
  { action: 'saml2.request.signature', category: 'protocol',
    label: 'A SAML 2.0 service provider\'s request signature was checked' },
  { action: 'gnap.grant.request', category: 'protocol',
    label: 'A GNAP grant was requested' },
  { action: 'gnap.grant.consent', category: 'protocol',
    label: 'A resource owner approved a GNAP grant' },
  { action: 'gnap.grant.deny', category: 'protocol',
    label: 'A resource owner did not approve a GNAP grant' },
  { action: 'gnap.grant.approve', category: 'protocol',
    label: 'A GNAP grant was approved and its tokens released' },
  { action: 'gnap.grant.revoke', category: 'protocol',
    label: 'A GNAP grant was revoked' },
  { action: 'gnap.grant.owner-queued', category: 'protocol',
    label: 'A GNAP grant waits for its absent resource owner\'s approval ' +
           'on the portal (#432 phase 6)' },
  { action: 'gnap.grant.forward', category: 'protocol',
    label: 'The person at a GNAP approval page was not the user the ' +
           'request named, and the grant was sent to that user\'s portal ' +
           '(#432 phase 6)' },
  // USER-MANAGED ACCESS 2.0 (#1168): the protection API's acts, each with
  // the resource server, the owner and the resource's id — never a
  // resource's name or description, which are the owner's data.
  { action: 'uma.resource.register', category: 'protocol',
    label: 'A UMA resource server registered a resource on an owner\'s ' +
           'behalf' },
  { action: 'uma.resource.update', category: 'protocol',
    label: 'A UMA resource server updated a registered resource' },
  { action: 'uma.resource.delete', category: 'protocol',
    label: 'A UMA resource server deleted a registered resource' },
  { action: 'uma.permission.ticket', category: 'protocol',
    label: 'A UMA resource server was issued a permission ticket' },
  // A resource owner's acts on their own policy (#1192): the share's id and
  // resource, never a recipient's claim value or a resource's name.
  // THE GRANT (#1193): one row per question a permission was put to, and
  // one per grant's outcome; a PCT's revocation.
  { action: 'uma.decision', category: 'authorization',
    label: 'A UMA permission was decided by one of its policies' },
  { action: 'uma.grant', category: 'protocol',
    label: 'A UMA uma-ticket grant was answered' },
  { action: 'uma.pct.revoke', category: 'protocol',
    label: 'A UMA persisted claims token was revoked' },
  { action: 'uma.approval.request', category: 'protocol',
    label: 'A UMA request was queued for its resource owner\'s approval' },
  { action: 'uma.approval.answer', category: 'admin',
    label: 'A resource owner approved or refused a UMA request' },
  { action: 'uma.claims.gathered', category: 'protocol',
    label: 'A requesting party was signed in at the UMA claims interaction ' +
           'endpoint' },
  { action: 'uma.share.add', category: 'admin',
    label: 'A resource owner shared a resource through UMA' },
  { action: 'uma.share.remove', category: 'admin',
    label: 'A resource owner removed a UMA share' },
  { action: 'uma.policy.alfa', category: 'admin',
    label: 'A resource owner rewrote their UMA policy as ALFA' },
  // PROTOCOLS -> UMA'S ACTS (#1195). An application owner's document is
  // changed under the three rows above; these are the administrator's own.
  { action: 'uma.resource-server.enable', category: 'admin',
    label: 'An application was made a UMA resource server on the console' },
  { action: 'uma.resource-server.disable', category: 'admin',
    label: 'An application stopped being a UMA resource server on the ' +
           'console, and its RPTs were revoked' },
  { action: 'uma.owns-resources.set', category: 'admin',
    label: 'Whether an application may own UMA resources was changed on ' +
           'the console' },
  { action: 'uma.rpt.revoke', category: 'admin',
    label: 'A UMA RPT was revoked on the console' },
  { action: 'gnap.grant.finalize', category: 'protocol',
    label: 'A GNAP grant was finalized, with the reason: issued, revoked, ' +
           'rejected or expired' },
  { action: 'gnap.token.issue', category: 'protocol',
    label: 'A GNAP access token was issued' },
  { action: 'gnap.token.rotate', category: 'protocol',
    label: 'A GNAP access token was rotated' },
  { action: 'gnap.token.revoke', category: 'protocol',
    label: 'A GNAP access token was revoked' },
  { action: 'gnap.rs.introspect', category: 'protocol',
    label: 'A resource server introspected a GNAP access token' },
  { action: 'gnap.rs.register', category: 'protocol',
    label: 'A resource server registered a GNAP resource set' },

  { action: 'ssf.stream.create', category: 'signals',
    label: 'A Shared Signals stream was created' },
  { action: 'ssf.stream.update', category: 'signals',
    label: 'A Shared Signals stream was changed' },
  { action: 'ssf.stream.delete', category: 'signals',
    label: 'A Shared Signals stream was deleted' },
  { action: 'ssf.stream.status', category: 'signals',
    label: 'A stream was enabled, paused or disabled' },
  { action: 'ssf.subject.change', category: 'signals',
    label: 'A subject was added to or removed from a stream' },
  { action: 'ssf.event.transmit', category: 'signals',
    label: 'A Security Event Token was delivered to a receiver' },
  // #1086: an administrator's announcement to the signed-in applications.
  { action: 'ssf.announcement.broadcast', category: 'signals',
    label: 'An announcement was broadcast to the signed-in applications' },
  { action: 'ssf.event.refused', category: 'signals',
    label: 'A receiver refused a Security Event Token' },
  { action: 'ssf.stream.dead', category: 'signals',
    label: 'A push stream was declared dead after only failed pushes' },
  { action: 'ssf.stream.revived', category: 'signals',
    label: 'A dead push stream was revived' },
  // #771: a hosted surface's receiver stream moved from push to poll.
  { action: 'ssf.stream.delivery', category: 'signals',
    label: 'A receiver stream moved from push to poll delivery' },
  { action: 'ssf.deadletter.clear', category: 'signals',
    label: 'A stream\'s dead-letter queue was emptied by hand' },
  { action: 'ssf.event.receive', category: 'signals',
    label: 'A Security Event Token was pushed AT this service' },

  // THE CAEP ROWS, in the same category on purpose: CAEP is a VOCABULARY
  // over Shared Signals rather than a family of its own, its events travel on
  // SSF streams and are recorded by `ssf.event.transmit` when they move, and a
  // second category would have split one delivery across two filters.
  //
  // What these three add is the half SSF's rows cannot say. `caep.event.auto`
  // is the one row in this whole log that records something THIS SERVICE
  // DECIDED TO DO — every other action here answers a request — so it is
  // written when the event becomes due rather than when it is sent, and the
  // `ssf.event.transmit` beside it is what says it went.
  { action: 'caep.event.auto', category: 'signals',
    label: 'A CAEP event became due because a session changed' },
  { action: 'caep.event.emit', category: 'signals',
    label: 'A CAEP event was emitted by hand' },
  { action: 'caep.session.reset', category: 'signals',
    label: 'One session\'s CAEP state was reset' },
  { action: 'caep.session.clear', category: 'signals',
    label: 'The CAEP session register was cleared' },

  // THE RISC ROWS, in the same category and for the same reason. What they add
  // beside CAEP's is the answer to a question CAEP's cannot be asked: CAEP
  // reports what happened to a SESSION and these report what happened to an
  // ACCOUNT, and `risc.event.auto` is the row that records this service
  // deciding to speak because its own DIRECTORY changed rather than because a
  // session did — which is a different act reaching a different observer, and
  // reading the two under one action would make "why did a receiver hear about
  // alice" unanswerable.
  { action: 'risc.event.auto', category: 'signals',
    label: 'A RISC event became due because the directory changed' },
  { action: 'risc.event.emit', category: 'signals',
    label: 'A RISC event was emitted by hand' },
  { action: 'risc.account.reset', category: 'signals',
    label: 'One account\'s RISC state was reset' },
  { action: 'risc.account.clear', category: 'signals',
    label: 'The RISC account register was cleared' },

  // ---------------------------------------------------------------------
  // #1347: a minted row a permanent data error dropped, its post-mortem. An
  // operator looking for it must be able to name it in `?action=`.
  { action: 'persistence.minted-drop', category: 'service',
    label: 'A minted row that could never commit was dropped' },
  // THE DATABASE CLIENT CERTIFICATE READ AGAIN (#2254), changed or refused.
  { action: 'persistence.database-certificate-changed', category: 'service',
    label: 'The database client certificate was read again and changed' },
  // #1590 P6: an operation that had written was rolled back.
  { action: 'persistence.unit-rolled-back', category: 'service',
    label: 'An operation was rolled back and its writes undone' },
  // #1590: what a partner did for this service and this service never
  // recorded, undone there or given up.
  { action: 'persistence.remote-compensation', category: 'service',
    label: 'An unrecorded change at another party was undone or given up' },
  // ---------------------------------------------------------------------
  // ACTIONS RECORDED AND NEVER LISTED (2026-09-26). Each was written by its
  // module and had no row here, so the audit filter could not name it — and
  // since #86 holds `?action=` to this list, `GET /admin-api/audit` REFUSED a
  // query for it. tests/audit_vocabulary.js now fails on the next one.
  // ---------------------------------------------------------------------
  { action: 'admin.aud-sub.set', category: 'admin',
    label: 'A person\'s aud_sub setting was changed by an administrator' },
  { action: 'admin.mfa.backup-codes.cleared', category: 'authentication',
    label: 'An administrator cleared a person\'s recovery codes' },
  { action: 'admin.password.reset-keytab', category: 'admin',
    label: 'An administrator reset a password and handed over the person\'s keytab' },
  { action: 'admin.user.attribute', category: 'admin',
    label: 'An administrator set, added or removed a person\'s attribute' },
  // #221's three, written by admin-core/admin_actions.ts' service account
  // action through `audited()` (2026-10-06): `set` reached the audit through
  // a literal too and was caught; `cleared` and `rotate` are built only in
  // that call and were as unqueryable.
  { action: 'admin.service-account.set', category: 'admin',
    label: 'An administrator made a person a service account, or changed ' +
           'its owner or destination' },
  { action: 'admin.service-account.cleared', category: 'admin',
    label: 'An administrator made a service account an ordinary person ' +
           'again' },
  // #602: one owner added or taken off, at once.
  { action: 'admin.service-account.owner-added', category: 'admin',
    label: 'An administrator added an owner to a service account' },
  { action: 'admin.service-account.owner-removed', category: 'admin',
    label: 'An administrator took an owner off a service account' },
  { action: 'admin.service-account.destination-set', category: 'admin',
    label: 'An administrator set or cleared a service account\'s push ' +
           'destination' },
  { action: 'admin.service-account.rotate', category: 'admin',
    label: 'An administrator asked for a service account\'s password to be ' +
           'rotated' },
  // And eight more `audited()` wrote with no row, found the same day by
  // widening tests/audit_vocabulary.js to read that helper's calls.
  { action: 'admin.app-password.created', category: 'admin',
    label: 'An administrator made an app password for a person' },
  { action: 'admin.app-password.revoked', category: 'admin',
    label: 'An administrator revoked a person\'s app password' },
  { action: 'admin.ciba.answered', category: 'admin',
    label: 'An administrator approved or denied a CIBA request (test ' +
           'control)' },
  { action: 'admin.device.removed', category: 'admin',
    label: 'An administrator removed a person\'s device' },
  { action: 'admin.ida.recorded', category: 'admin',
    label: 'An administrator recorded an identity verification for a ' +
           'person' },
  { action: 'admin.ida.removed', category: 'admin',
    label: 'An administrator removed a person\'s identity verification' },
  { action: 'admin.siop.enrolled', category: 'admin',
    label: 'An administrator enrolled a self-issued (SIOPv2) subject for a ' +
           'person' },
  { action: 'admin.siop.removed', category: 'admin',
    label: 'An administrator removed a person\'s self-issued (SIOPv2) ' +
           'subject' },
  { action: 'admin.siop.preferred', category: 'admin',
    label: 'An administrator marked a person\'s proved DID as preferred, ' +
           'or cleared the mark' },
  // A passkey an administrator enrols (#945) or upgrades (#939), written
  // by admin-core/admin_actions.ts. The filter has to name each one:
  // since #86 an action missing here is refused by GET /admin-api/audit.
  { action: 'admin.passkey.enrolment-started', category: 'authentication',
    label: 'An administrator started enrolling a passkey for a person' },
  { action: 'admin.passkey.enrolment-refused', category: 'authentication',
    label: 'An administrator\'s passkey enrolment for a person was ' +
           'refused' },
  { action: 'admin.passkey.enrolled', category: 'authentication',
    label: 'An administrator enrolled a passkey for a person' },
  { action: 'admin.passkey.upgrade-started', category: 'authentication',
    label: 'An administrator started upgrading a person\'s passkey' },
  { action: 'admin.passkey.upgrade-refused', category: 'authentication',
    label: 'An administrator\'s passkey upgrade was refused' },
  { action: 'admin.passkey.upgrade-proved', category: 'authentication',
    label: 'An administrator proved a person\'s classical passkey' },
  { action: 'admin.passkey.upgrade-cancelled', category: 'authentication',
    label: 'An administrator cancelled a person\'s passkey upgrade' },
  { action: 'admin.passkey.upgraded', category: 'authentication',
    label: 'An administrator upgraded a person\'s passkey to ML-DSA' },
  // A federation partner's Shared Signals (#153, #373): ssf_transmitters.ts
  // records these through its own `audited()`, three by name and six as
  // 'ssf.signals.' + the stream act — none had a row until the widened
  // tests/audit_vocabulary.js read that helper (2026-10-06).
  { action: 'ssf.signals.discover', category: 'signals',
    label: 'A federation partner\'s Shared Signals configuration was ' +
           'discovered' },
  { action: 'ssf.signals.stream', category: 'signals',
    label: 'A stream was created at a federation partner\'s Shared ' +
           'Signals transmitter' },
  { action: 'ssf.signals.unblock', category: 'signals',
    label: 'Sign-ins a federation partner\'s signal had blocked were ' +
           'allowed again' },
  { action: 'ssf.signals.read-stream', category: 'signals',
    label: 'A federation partner\'s stream was read' },
  { action: 'ssf.signals.update-stream', category: 'signals',
    label: 'A federation partner\'s stream was updated' },
  { action: 'ssf.signals.delete-stream', category: 'signals',
    label: 'A federation partner\'s stream was deleted' },
  { action: 'ssf.signals.set-status', category: 'signals',
    label: 'A federation partner\'s stream status was set' },
  { action: 'ssf.signals.add-subject', category: 'signals',
    label: 'A subject was added to a federation partner\'s stream' },
  { action: 'ssf.signals.remove-subject', category: 'signals',
    label: 'A subject was removed from a federation partner\'s stream' },
  { action: 'ssf.signals.verify', category: 'signals',
    label: 'A federation partner\'s stream was asked for a verification ' +
           'event' },
  { action: 'application.key-issued', category: 'application',
    label: 'A hosted surface\'s client key pair was issued by the CA' },
  { action: 'enrollment.acme.account.create', category: 'protocol',
    label: 'An ACME account was created' },
  { action: 'enrollment.acme.account.deactivate', category: 'protocol',
    label: 'An ACME account was deactivated' },
  { action: 'enrollment.acme.account.key-change', category: 'protocol',
    label: 'An ACME account\'s key was changed' },
  { action: 'enrollment.eab.create', category: 'authentication',
    label: 'An ACME External Account Binding key was made' },
  { action: 'enrollment.eab.delete', category: 'authentication',
    label: 'An ACME External Account Binding key was removed' },
  { action: 'enrollment.challenge.create', category: 'authentication',
    label: 'A SCEP challenge password was made' },
  { action: 'enrollment.challenge.delete', category: 'authentication',
    label: 'A SCEP challenge password was removed' },
  { action: 'enrollment.issue', category: 'protocol',
    label: 'A certificate was issued through ACME, EST or SCEP' },
  { action: 'enrollment.issue.refused', category: 'protocol',
    label: 'A certificate enrollment was refused' },
  { action: 'enrollment.revoke', category: 'protocol',
    label: 'An enrolled certificate was revoked' },
  { action: 'federation.signal-block', category: 'session',
    label: 'A federation partner\'s Shared Signals blocked its sign-ins of ' +
           'a person (#373)' },
  { action: 'federation.signal-unblock', category: 'session',
    label: 'A federation partner\'s Shared Signals lifted its block on a ' +
           'person (#373)' },
  { action: 'federation.signout', category: 'session',
    label: 'A federation partner\'s sign-out ended a session' },
  { action: 'federation.signout-answered', category: 'session',
    label: 'A federation partner confirmed a sign-out this service sent' },
  { action: 'federation.unlink', category: 'directory',
    label: 'A federation link was removed from a person' },
  // A CONSUMER PROVIDER'S PEOPLE (#565): a person connecting a provider to
  // their own account on the portal, and a provider's server-to-server
  // notification about one of its people (Apple's), fanned out to every
  // cell since #727.
  { action: 'federation.connected', category: 'directory',
    label: 'A person connected a consumer or social provider to their ' +
           'account' },
  { action: 'federation.provider-notification', category: 'directory',
    label: 'A consumer provider\'s notification about one of its people ' +
           'was accepted' },
  { action: 'federation.group-ignored', category: 'directory',
    label: 'A partner\'s group name was not applied, because it names a ' +
           'group that relationship did not create or one that grants ' +
           'something by being held (#358)' },
  { action: 'group.add-member', category: 'directory',
    label: 'A member was added to a group' },
  { action: 'group.add-owner', category: 'directory',
    label: 'An owner was added to a group' },
  { action: 'group.remove-owner', category: 'directory',
    label: 'An owner was taken off a group' },
  { action: 'group.owner-protected', category: 'directory',
    label: 'A group was closed to its owners, or opened to them again' },
  { action: 'group.set-mail', category: 'directory',
    label: 'A group was given an address, or its address was taken away' },
  { action: 'group.set-policy', category: 'directory',
    label: 'A group was given a named policy, or the name was cleared' },
  { action: 'krb5.keytab.person', category: 'authentication',
    label: 'A person\'s keytab was made from a password in hand' },
  { action: 'krb5.keytab.superseded', category: 'authentication',
    label: 'A person\'s exported keytab was superseded by new keys' },
  { action: 'logout.backchannel.retry', category: 'session',
    label: 'A dead back-channel Logout Token delivery was retried' },
  { action: 'oauth.device-secret.revoke', category: 'protocol',
    label: 'A Native SSO device secret was revoked' },
  { action: 'oauth2.ciba.notify', category: 'protocol',
    label: 'A CIBA ping or push notification was delivered or failed' },
  { action: 'oauth2.claim-source-linked', category: 'authentication',
    label: 'A person linked a Claims Provider' },
  { action: 'oauth2.claim-source-link-refused', category: 'authentication',
    label: 'A Claims Provider\'s callback was refused: the link was ' +
           'unknown, or arrived in another sign-on session (#568)' },
  { action: 'oauth2.claims-providers.add-provider', category: 'admin',
    label: 'A Claims Provider was registered' },
  { action: 'oauth2.claims-providers.update-provider', category: 'admin',
    label: 'A Claims Provider was changed' },
  { action: 'oauth2.claims-providers.remove-provider', category: 'admin',
    label: 'A Claims Provider was removed' },
  { action: 'oauth2.claims-providers.revoke-link', category: 'admin',
    label: 'A person\'s Claims Provider link was revoked' },
  { action: 'oauth2.command', category: 'protocol',
    label: 'An OpenID Provider Command was received' },
  { action: 'oauth2.command.tenant', category: 'protocol',
    label: 'An OpenID Provider tenant command was carried out' },
  { action: 'oauth2.grant-revoked', category: 'protocol',
    label: 'A Grant Management grant was revoked' },
  // ASVS 5.0.0 8.3.2: one row per change, with the count of tokens revoked
  // (oauth-oidc/authorization_revocation.ts).
  { action: 'oauth2.authorization-change-revoked', category: 'admin',
    label: 'Tokens carrying an authorization that was taken away were ' +
           'revoked' },
  { action: 'oauth2.par.withdraw', category: 'admin',
    label: 'A pushed authorization request was withdrawn' },
  { action: 'password.set', category: 'authentication',
    label: 'An administrator set a person\'s password' },
  // A SERVICE ACCOUNT'S ROTATION (#221 P4), written by
  // `common/service_account_rotation.ts` through `audit.record()` rather
  // than `audited()`, which is why the widened vocabulary check did not
  // find them.
  { action: 'service-account.rotated', category: 'authentication',
    label: 'A service account\'s password was rotated and pushed to its ' +
           'destination' },
  { action: 'service-account.rotation-failed', category: 'authentication',
    label: 'A service account\'s password did not rotate; nothing changed' },
  { action: 'portal.app-password.created', category: 'authentication',
    label: 'A person made an app password' },
  { action: 'portal.app-password.revoked', category: 'authentication',
    label: 'A person revoked an app password' },
  { action: 'portal.app-password.csrf', category: 'authentication',
    label: 'An app password form was refused for its CSRF token' },
  { action: 'portal.certificates.csrf', category: 'authentication',
    label: 'A certificates form was refused for its CSRF token' },
  { action: 'portal.device.remove', category: 'authentication',
    label: 'A person removed a Native SSO device' },
  { action: 'portal.device.remember-browser', category: 'authentication',
    label: 'A person remembered the browser they were using on ' +
           '/portal/devices (#265)' },
  { action: 'portal.kerberos.keytab', category: 'authentication',
    label: 'A person downloaded their own keytab' },
  { action: 'portal.kerberos.refused', category: 'authentication',
    label: 'A person\'s keytab request was refused' },
  { action: 'portal.kerberos.csrf', category: 'authentication',
    label: 'A Kerberos form was refused for its CSRF token' },
  { action: 'portal.key.started', category: 'authentication',
    label: 'A person started enrolling a security key' },
  { action: 'portal.key.refused', category: 'authentication',
    label: 'A person\'s security key enrolment was refused' },
  { action: 'portal.key.upgrade-started', category: 'authentication',
    label: 'A person started upgrading a classical passkey to ML-DSA' },
  { action: 'portal.key.upgrade-refused', category: 'authentication',
    label: 'A person\'s passkey upgrade was refused' },
  { action: 'portal.key.upgraded', category: 'authentication',
    label: 'A person upgraded a classical passkey to ML-DSA' },
  { action: 'portal.mfa.backup-codes.generated', category: 'authentication',
    label: 'A person generated a set of recovery codes' },
  { action: 'portal.mfa.backup-codes.confirmed', category: 'authentication',
    label: 'A person confirmed they kept their recovery codes' },
  { action: 'portal.mfa.backup-codes.discarded', category: 'authentication',
    label: 'A person discarded a generated set of recovery codes' },
  { action: 'portal.risc.optOutInitiated', category: 'signals',
    label: 'A person started opting out of RISC' },
  { action: 'portal.risc.optOutCancelled', category: 'signals',
    label: 'A person cancelled a RISC opt-out' },
  { action: 'portal.risc.optIn', category: 'signals',
    label: 'A person opted back in to RISC' },
  { action: 'portal.signing-key.issued', category: 'authentication',
    label: 'A person issued their own signing key pair' },
  { action: 'portal.signing-key.removed', category: 'authentication',
    label: 'A person took their signing key pair off' },
  { action: 'portal.signing-key.csrf', category: 'authentication',
    label: 'A signing key form was refused for its CSRF token' },
  // #1290: a person's key pair is removed by REVOKING it, row by row.
  { action: 'portal.signing-key.revoked', category: 'authentication',
    label: 'A person revoked one of their signing key pairs' },
  // An OpenSSH user certificate from the realm's user CA (#1955 P3):
  // `common/ssh_user_ca.ts` writes the issue, `account-api/ssh_user_ca.ts`
  // the holder's revocation.
  { action: 'ssh-user-ca.issue', category: 'authentication',
    label: 'A person was issued an SSH user certificate' },
  { action: 'ssh-user-ca.revoke', category: 'authentication',
    label: 'A person revoked one of their SSH user certificates' },
  { action: 'ssh-user-ca.entry-refused', category: 'authentication',
    label: 'An SSH user certificate written onto a person\'s entry ' +
           'was refused: the CA did not issue it to them, or it is ' +
           'revoked or expired' },
  // #1291: a person's own did:web, published from the user portal.
  { action: 'did.person.published', category: 'authentication',
    label: 'A person published a did:web of their own' },
  { action: 'did.person.version', category: 'authentication',
    label: 'A person\'s published DID document gained a new version' },
  { action: 'did.person.authorized', category: 'authentication',
    label: 'A person authorized a key on their published DID' },
  { action: 'did.person.deactivated', category: 'authentication',
    label: 'A person deactivated their published DID' },
  { action: 'admin.did.deactivated', category: 'authentication',
    label: 'An administrator deactivated a person\'s published DID' },
  { action: 'portal.siop.enrol', category: 'authentication',
    label: 'A person enrolled a self-issued subject by proving it with a ' +
           'wallet' },
  { action: 'portal.siop.remove', category: 'authentication',
    label: 'A person removed a self-issued subject' },
  // THE PREFERRED DID (#693, phase 2): the one proved DID the `did` claim
  // releases, marked or cleared by the person.
  { action: 'portal.siop.prefer', category: 'authentication',
    label: 'A person marked a proved DID as their preferred one, or ' +
           'cleared the mark' },
  // THE PAGES THAT SHOW THEM: /portal/self-issued, and the DID document a
  // did:jwk or did:key subject resolves to on /portal/self-issued/did.
  { action: 'portal.siop.view', category: 'authentication',
    label: 'A person could not be shown their self-issued subjects' },
  { action: 'portal.siop.did', category: 'authentication',
    label: 'A person could not be shown a self-issued subject\'s DID ' +
           'document' },
  { action: 'siop.key.pinned', category: 'authentication',
    label: 'A did:web self-issued subject enrolled with no pinned key was ' +
           'pinned to the key it signed in with (development only)' },
  { action: 'siop.key.refused', category: 'authentication',
    label: 'A did:web self-issued sign-in was refused: the key was not the ' +
           'one pinned at enrolment, or none was pinned' },
  { action: 'portal.vc.offer', category: 'protocol',
    label: 'A person made a Credential Offer for their own wallet' },
  { action: 'portal.vc.remove', category: 'protocol',
    label: 'A person removed a credential this realm issued them' },
  { action: 'risk.feedback', category: 'authentication',
    label: 'Feedback on a risk assessment was recorded' },
  { action: 'risk.response', category: 'authentication',
    label: 'A risk response was carried out' },
  { action: 'risk.terms.accept', category: 'admin',
    label: 'A risk dataset provider\'s terms were accepted' },
  { action: 'attribute-sources.add', category: 'admin',
    label: 'An attribute source was added' },
  { action: 'attribute-sources.update', category: 'admin',
    label: 'An attribute source was changed' },
  { action: 'attribute-sources.remove', category: 'admin',
    label: 'An attribute source was removed' },
  { action: 'attribute-sources.refresh', category: 'admin',
    label: 'People were read from an attribute source by hand' },
  // THE OUTBOUND SCIM CLIENT (#552): its configuration, an operator's acts on
  // its queues and a reconciliation, and each delivery that finished (one row
  // per finished delivery, never per attempt).
  { action: 'scim-client.change', category: 'admin',
    label: 'An outbound SCIM client was added, changed or removed' },
  { action: 'scim-client.delivery', category: 'admin',
    label: 'A change was delivered to a SCIM service provider, or ' +
           'dead-lettered' },
  { action: 'scim-client.reconcile', category: 'admin',
    label: 'An outbound SCIM client reconciled its service provider' },
  { action: 'scim-client.queue', category: 'admin',
    label: 'A dead letter of an outbound SCIM client was retried or purged' },
  // #2733: an administrator or a role group kept out of a client, and
  // released again; one row per change of the decision.
  { action: 'scim-client.kept-out', category: 'admin',
    label: 'An outbound SCIM client kept an administrator or a role group ' +
           'out, or stopped keeping one out' },
  { action: 'secret-destination.push', category: 'admin',
    label: 'A service account\'s password was pushed to a secret ' +
           'destination' },
  { action: 'secret-destination.test-push', category: 'admin',
    label: 'A canary version was pushed to a secret destination\'s test ' +
           'secret' },
  { action: 'roles.add-owner', category: 'admin',
    label: 'An owner was added to a role' },
  { action: 'roles.remove-owner', category: 'admin',
    label: 'An owner was taken off a role' },
  // #454's two, written by admin_actions.ts through a ternary the vocabulary
  // test could not read, so they had no row; and since 2026-11-13 the
  // directory writes `roles.unconfer` when a deleted application is taken
  // off the clients conferring a role (#1612's review).
  { action: 'roles.confer', category: 'admin',
    label: 'A client was made to confer a role on everybody who signs in ' +
           'through it' },
  { action: 'roles.unconfer', category: 'admin',
    label: 'A client no longer confers a role on everybody who signs in ' +
           'through it' },
  { action: 'roles.create', category: 'admin',
    label: 'A role was created' },
  { action: 'roles.delete', category: 'admin',
    label: 'A role was deleted' },
  { action: 'roles.describe', category: 'admin',
    label: 'A role\'s description, display name or member types were set' },
  // DYNAMIC SELECTABLE ROLES (#1072): how a role is held, how a dynamic one
  // is chosen, and each eligibility decision (an offer at sign-in, an
  // administrator's test).
  { action: 'roles.set-mode', category: 'admin',
    label: 'A role was made static or dynamic selectable' },
  { action: 'roles.set-selection', category: 'admin',
    label: 'How a dynamic role is chosen at sign-in was set' },
  { action: 'roles.eligibility', category: 'authorization',
    label: 'A person\'s eligibility for a dynamic role was decided' },
  { action: 'roles.selection.offered', category: 'authentication',
    label: 'Dynamic roles were offered at a sign-in' },
  { action: 'roles.selection.chosen', category: 'authentication',
    label: 'Dynamic roles were chosen at a sign-in' },
  { action: 'roles.selection.refused', category: 'authentication',
    label: 'A sign-in\'s choice of dynamic roles was refused' },
  { action: 'roles.selection.dropped', category: 'authorization',
    label: 'A chosen dynamic role was left off a token' },
  // MONITORING → NODE HEALTH'S COLLECT BUTTONS (#611): one row per press,
  // however many isolates it reached. `admin-ui/node_health_admin.ts`.
  { action: 'node-health.collect-garbage', category: 'admin',
    label: 'A full garbage collection was run in a process or worker ' +
           'thread of a node' },
  { action: 'saml2.authnrequest', category: 'protocol',
    label: 'A SAML 2.0 AuthnRequest was refused' },
  { action: 'saml2.artifact.resolve', category: 'protocol',
    label: 'A SAML 2.0 artifact resolution was refused' },
  { action: 'saml2.attribute-query', category: 'protocol',
    label: 'A SAML 2.0 attribute query was answered or refused' },
  { action: 'saml2.metadata.mdq', category: 'protocol',
    label: 'A SAML metadata MDQ lookup was made or refused' },
  { action: 'saml2.metadata.refresh', category: 'protocol',
    label: 'A service provider\'s SAML metadata was refreshed' },
  // SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561): `authn/CLAUDE.md`.
  { action: 'account.add', category: 'session',
    label: 'A session joined a browser\'s account set' },
  { action: 'account.select', category: 'session',
    label: 'An account was chosen at the account picker' },
  { action: 'account.switch', category: 'session',
    label: 'A browser\'s default account changed' },
  { action: 'account.forget', category: 'session',
    label: 'A browser forgot a signed-out account' },
  { action: 'account.ambiguous', category: 'session',
    label: 'A request did not say which of a browser\'s accounts it was for' },
  { action: 'session.reauthenticate', category: 'session',
    label: 'The same person signed in again on a live session' },
  // A SESSION THAT ALREADY EXISTED, PRESENTED AND HONOURED: single sign-on.
  // authn.ts's notePresented() writes it where it reports CAEP's
  // `session-presented`, so the sign-in's own return trip is not one. It is
  // an attempt on both Authentication attempts tabs: a person who reached an
  // application on the session they already held authenticated to nobody,
  // and without this row that visit was on neither tab.
  { action: 'session.presented', category: 'session',
    label: 'An existing sign-on session was presented to an application' },
  { action: 'session.refuse', category: 'session',
    label: 'A session was refused for its sign-in mechanism' },
  { action: 'session.refused', category: 'session',
    label: 'A hosted surface refused a session' },
  { action: 'ssf.event.act', category: 'signals',
    label: 'A received Security Event was acted on' },
  { action: 'ssf.stream.swept', category: 'signals',
    label: 'A stale receiver stream was swept' },
  { action: 'xacml.pep.enable', category: 'authorization',
    label: 'A remote PEP was enabled' },
  { action: 'xacml.pep.disable', category: 'authorization',
    label: 'A remote PEP was disabled' },
  { action: 'xacml.pep.forget', category: 'authorization',
    label: 'A remote PEP was forgotten' },
  // The remote PEP's reverse proxy (#1760).
  { action: 'xacml.pep.proxy.set', category: 'authorization',
    label: 'A remote PEP\'s reverse-proxy configuration was set' },
  { action: 'xacml.pep.proxy.clear', category: 'authorization',
    label: 'A remote PEP\'s reverse-proxy configuration was removed' },
  { action: 'xacml.pep.validate', category: 'authorization',
    label: 'A remote PEP\'s proxy asked for a credential to be validated' },
  // The Sync button (`xacml/xacml_admin.ts`'s `syncPep()`): a full pull
  // asked of one PEP, whether or not its nudges are stopped.
  { action: 'xacml.pep.sync', category: 'authorization',
    label: 'A remote PEP was asked to pull its whole configuration now' },
  // A defined HTTPS listener's certificate, issued over the key the PEP
  // generated (`xacml/xacml_pep_tls.ts`'s `issueForListener()`, #1760).
  { action: 'xacml.pep.listener.certificate', category: 'authorization',
    label: 'A remote PEP\'s HTTPS listener was issued a certificate' },
  // Remote PEP clusters: one configuration shared by several PEPs.
  { action: 'xacml.pep.cluster.create', category: 'authorization',
    label: 'A remote PEP cluster was created' },
  { action: 'xacml.pep.cluster.delete', category: 'authorization',
    label: 'A remote PEP cluster was deleted' },
  { action: 'xacml.pep.cluster.member.add', category: 'authorization',
    label: 'A remote PEP was added to a cluster' },
  { action: 'xacml.pep.cluster.member.set', category: 'authorization',
    label: 'The addresses of a remote PEP cluster\'s member were set' },
  { action: 'xacml.pep.cluster.member.remove', category: 'authorization',
    label: 'A remote PEP was removed from a cluster' },
  { action: 'xacml.policy.write', category: 'authorization',
    label: 'An XACML policy was written' },
  { action: 'xacml.policy.delete', category: 'authorization',
    label: 'An XACML policy was deleted' },
  { action: 'report.definition.create', category: 'admin',
    label: 'A report definition was created' },
  { action: 'report.definition.update', category: 'admin',
    label: 'A report definition was updated' },
  { action: 'report.definition.share', category: 'admin',
    label: 'A report definition was shared with a group' },
  { action: 'report.definition.delete', category: 'admin',
    label: 'A report definition was deleted' },
  { action: 'report.job.submit', category: 'admin',
    label: 'A report job was submitted' },
  { action: 'report.job.start', category: 'admin',
    label: 'A report job started' },
  { action: 'report.job.complete', category: 'admin',
    label: 'A report job completed' },
  { action: 'report.job.fail', category: 'admin',
    label: 'A report job failed' },
  { action: 'report.job.cancel', category: 'admin',
    label: 'A report job was cancelled' },
  { action: 'report.notify', category: 'admin',
    label: 'A report completion notice was sent' },
  { action: 'report.query', category: 'admin',
    label: 'A report query was run' },
  { action: 'report.job.retrieve', category: 'admin',
    label: 'A report result was retrieved' },
  // AUDIT EXPORT (#641). A destination's configuration changed, or an
  // operator asked it to take a synthetic event. The delivery itself is
  // service.failure, and those rows carry detail.exportSkip so the export
  // does not ship its own failures back out.
  { action: 'admin.audit-export.add', category: 'admin',
    label: 'An audit export destination was added' },
  { action: 'admin.audit-export.update', category: 'admin',
    label: 'An audit export destination was updated' },
  { action: 'admin.audit-export.remove', category: 'admin',
    label: 'An audit export destination was removed' },
  { action: 'admin.audit-export.enable', category: 'admin',
    label: 'An audit export destination was enabled' },
  { action: 'admin.audit-export.disable', category: 'admin',
    label: 'An audit export destination was disabled' },
  { action: 'admin.audit-export.test', category: 'admin',
    label: 'An audit export destination was tested' },
  // THE TEST EVENT ITSELF (#641). Never recorded here: it is what a
  // destination RECEIVES when an administrator presses Test, and a SIEM
  // filtering on actions needs this one named like every other.
  { action: 'audit.export.test', category: 'service',
    label: 'A test event an audit export destination was sent' },

  // ---------------------------------------------------------------------
  // ACTIONS BUILT AT RUN TIME AND NEVER LISTED (2026-11-16). Each was
  // written by its module with no row here: built from a prefix and a
  // suffix, handed through a helper's parameter, chosen by a ternary, or
  // read from a table, none of which tests/audit_vocabulary.js read until
  // then. A row whose site names no category was recorded as `protocol`;
  // the row now says what it is about.
  // ---------------------------------------------------------------------
  // admin-core/admin_actions.ts
  { action: 'certificate.stored', category: 'authentication',
    label: 'A certificate was stored on a person\'s or an application\'s ' +
           'entry' },
  { action: 'certificate.unstored', category: 'authentication',
    label: 'A certificate was removed from a person\'s or an application\'s ' +
           'entry' },
  // ws-trust/ws_decryption_key.ts (#1668): an application's own WS-Trust
  // decryption key pair, issued from the realm's CA, uploaded or removed.
  { action: 'wstrust.decryption-key.issue', category: 'admin',
    label: 'A WS-Trust decryption key pair was issued to an application' },
  { action: 'wstrust.decryption-key.upload', category: 'admin',
    label: 'A WS-Trust decryption key pair was uploaded for an application' },
  { action: 'wstrust.decryption-key.remove', category: 'admin',
    label: 'An application\'s WS-Trust decryption key pair was removed' },
  { action: 'federation.link.add', category: 'admin',
    label: 'An administrator linked a person to a partner\'s subject' },
  { action: 'federation.link.remove', category: 'admin',
    label: 'An administrator unlinked a person from a partner\'s subject' },
  { action: 'roles.grant', category: 'admin',
    label: 'A role was given to a person, a group or an application' },
  { action: 'roles.revoke', category: 'admin',
    label: 'A role was taken away from a person, a group or an application' },
  { action: 'roles.authorize', category: 'admin',
    label: 'A role was made to authorize a permission' },
  { action: 'roles.unauthorize', category: 'admin',
    label: 'A role no longer authorizes a permission' },
  { action: 'krb5.trust.add', category: 'admin',
    label: 'A Kerberos trust was added' },
  { action: 'krb5.trust.update', category: 'admin',
    label: 'A Kerberos trust was changed' },
  { action: 'krb5.trust.enable', category: 'admin',
    label: 'A Kerberos trust was enabled' },
  { action: 'krb5.trust.disable', category: 'admin',
    label: 'A Kerberos trust was disabled' },
  { action: 'krb5.trust.rotate-key', category: 'admin',
    label: 'A Kerberos trust\'s key was rotated' },
  { action: 'krb5.trust.remove', category: 'admin',
    label: 'A Kerberos trust was removed' },
  { action: 'krb5.trust.pair', category: 'admin',
    label: 'A Kerberos trust was paired with another trust realm' },
  // admin-core/policy_kinds.ts' `auditAction`s, which /admin/policies and
  // /admin-api write when a profile is saved or put back, or an act done.
  { action: 'admin.authn-policy.save-named', category: 'admin',
    label: 'A named authentication policy was created or replaced' },
  { action: 'admin.authn-policy.delete-named', category: 'admin',
    label: 'A named authentication policy was deleted' },
  { action: 'admin.service-account-policy.change', category: 'admin',
    label: 'A service account policy profile was changed' },
  { action: 'admin.passkey-policy.change', category: 'admin',
    label: 'A passkey policy profile was changed' },
  { action: 'admin.passkey-client.clear', category: 'admin',
    label: 'ML-DSA was offered again to one learned passkey client, or to ' +
           'every one' },
  { action: 'admin.attribute-policy.change', category: 'admin',
    label: 'An attribute policy profile was changed' },
  { action: 'admin.attribute-policy.define', category: 'admin',
    label: 'A custom attribute was defined in a realm' },
  { action: 'admin.attribute-policy.update', category: 'admin',
    label: 'A realm\'s custom attribute was changed' },
  { action: 'admin.attribute-policy.undefine', category: 'admin',
    label: 'A realm\'s custom attribute was removed' },
  // authn/device_bound_sessions.ts
  { action: 'authn.session.registration.refused', category: 'session',
    label: 'Binding a sign-on session to its browser\'s key was refused' },
  { action: 'authn.session.refresh.refused', category: 'session',
    label: 'Renewing a device-bound session\'s cookie was refused' },
  // common/account_state.ts
  { action: 'account.disable', category: 'directory',
    label: 'A person\'s account was disabled' },
  { action: 'account.enable', category: 'directory',
    label: 'A person\'s account was enabled' },
  // common/account_review.ts (ASVS 5.0.0 14.2.7): the optional delete job's
  // run; each account it deletes is its own `user.delete` row.
  { action: 'account.dormant-delete', category: 'directory',
    label: 'Dormant and disabled accounts were deleted by the optional job' },
  // common/ida_evidence_retention.ts (ASVS 5.0.0 14.2.7)
  { action: 'identity-assurance.evidence-expired', category: 'directory',
    label: 'A person\'s identity-verification evidence was removed after ' +
           'its retention' },
  { action: 'identity-assurance.evidence-retention', category: 'directory',
    label: 'The identity-verification evidence retention job ran' },
  // common/cert_enrollment.ts, whose site names `configuration`, which is
  // not a category.
  { action: 'enrollment.hostname.add', category: 'admin',
    label: 'A host name was registered on an entry for certificate ' +
           'enrollment' },
  { action: 'enrollment.hostname.remove', category: 'admin',
    label: 'A host name was removed from an entry for certificate ' +
           'enrollment' },
  // common/devices.ts
  { action: 'device.risk', category: 'directory',
    label: 'A registered device\'s risk level was set' },
  // common/admin_device_requirement.ts (#2179): the realm's administrators
  // now need a compliant registered device — armed on first proof.
  { action: 'device.admin-requirement-armed', category: 'admin',
    label: 'The realm\'s administrators now need a compliant registered ' +
           'device' },
  // federation/federation.js' recordChange()
  { action: 'federation.create', category: 'admin',
    label: 'A federation relationship was created' },
  { action: 'federation.update', category: 'admin',
    label: 'A federation relationship was changed' },
  { action: 'federation.delete', category: 'admin',
    label: 'A federation relationship was deleted' },
  { action: 'federation.encryption-key', category: 'admin',
    label: 'A federation relationship\'s encryption keys changed' },
  { action: 'federation.client-certificate', category: 'admin',
    label: 'A federation relationship was given a client certificate' },
  { action: 'federation.refused', category: 'authentication',
    label: 'A federated sign-in through a relationship was refused' },
  // kerberos/krb5_person_keys.ts: the scheduler's, and an operator's.
  { action: 'krb5.krbtgt.created', category: 'authentication',
    label: 'A realm\'s krbtgt key was created' },
  { action: 'krb5.krbtgt.rotated', category: 'authentication',
    label: 'A realm\'s krbtgt key was rotated' },
  { action: 'krb5.krbtgt.invalidated', category: 'authentication',
    label: 'A realm\'s krbtgt key was replaced and every older one ' +
           'invalidated' },
  { action: 'admin.krb5.krbtgt.created', category: 'admin',
    label: 'An operator created a realm\'s krbtgt key' },
  { action: 'admin.krb5.krbtgt.rotated', category: 'admin',
    label: 'An operator rotated a realm\'s krbtgt key' },
  { action: 'admin.krb5.krbtgt.invalidated', category: 'admin',
    label: 'An operator replaced a realm\'s krbtgt key and invalidated ' +
           'every older one' },
  // oauth-oidc/ciba.ts
  { action: 'ciba.approved', category: 'authentication',
    label: 'A person approved a backchannel sign-in request' },
  { action: 'ciba.denied', category: 'authentication',
    label: 'A person denied a backchannel sign-in request' },
  // oidfed/oidfed.ts
  { action: 'oidfed.subordinate-suspended', category: 'admin',
    label: 'An OpenID Federation subordinate was suspended' },
  { action: 'oidfed.subordinate-reinstated', category: 'admin',
    label: 'An OpenID Federation subordinate was reinstated' },
  { action: 'oidfed.collection-crawled', category: 'admin',
    label: 'An OpenID Federation Entity Collection was crawled' },
  // portal/
  { action: 'portal.device.approve', category: 'authentication',
    label: 'A person approved a device sign-in on the portal' },
  { action: 'portal.device.deny', category: 'authentication',
    label: 'A person denied a device sign-in on the portal' },
  { action: 'portal.device.prove', category: 'authentication',
    label: 'A person proved a device\'s key on the portal' },
  { action: 'portal.device.link', category: 'authentication',
    label: 'A person linked a device to a passkey on the portal' },
  { action: 'portal.vc.view', category: 'protocol',
    label: 'Viewing the credentials a person may be offered was refused' },
  // risk/risk_datasets.ts
  { action: 'risk.dataset.import', category: 'admin',
    label: 'A risk dataset was imported' },
  { action: 'risk.dataset.activate', category: 'admin',
    label: 'A version of a risk dataset was made the active one' },
  { action: 'risk.dataset.delete', category: 'admin',
    label: 'A version of a risk dataset was deleted' },
  // ssf/ssf_transmitters.ts' streamAct()
  { action: 'ssf.signals.replace-stream', category: 'signals',
    label: 'A partner\'s Shared Signals stream was replaced' },
  { action: 'ssf.signals.read-status', category: 'signals',
    label: 'A partner\'s Shared Signals stream status was read' },
  // xacml/xacml_admin.ts, from `owner.audit`: a remote PEP's, and a remote
  // PEP cluster's, whose configuration its members share.
  { action: 'xacml.pep.listener.set', category: 'authorization',
    label: 'A remote PEP\'s listener was defined' },
  { action: 'xacml.pep.listener.remove', category: 'authorization',
    label: 'A remote PEP\'s listener was removed' },
  { action: 'xacml.pep.listener.renew', category: 'authorization',
    label: 'A remote PEP was asked for a new certificate for a listener' },
  { action: 'xacml.pep.listener.environment', category: 'authorization',
    label: 'The tuning of a remote PEP\'s environment listener was set' },
  { action: 'xacml.pep.settings.set', category: 'authorization',
    label: 'A remote PEP\'s managed settings were set' },
  { action: 'xacml.pep.settings.clear', category: 'authorization',
    label: 'A remote PEP\'s managed settings were cleared' },
  { action: 'xacml.pep.cluster.listener.set', category: 'authorization',
    label: 'A remote PEP cluster\'s listener was defined' },
  { action: 'xacml.pep.cluster.listener.remove', category: 'authorization',
    label: 'A remote PEP cluster\'s listener was removed' },
  { action: 'xacml.pep.cluster.listener.renew', category: 'authorization',
    label: 'A remote PEP cluster was asked for a new certificate for a ' +
           'listener' },
  { action: 'xacml.pep.cluster.listener.environment',
    category: 'authorization',
    label: 'The tuning of a remote PEP cluster\'s environment listener was ' +
           'set' },
  { action: 'xacml.pep.cluster.settings.set', category: 'authorization',
    label: 'A remote PEP cluster\'s managed settings were set' },
  { action: 'xacml.pep.cluster.settings.clear', category: 'authorization',
    label: 'A remote PEP cluster\'s managed settings were cleared' },
  { action: 'xacml.pep.cluster.proxy.set', category: 'authorization',
    label: 'A remote PEP cluster\'s reverse-proxy configuration was set' },
  { action: 'xacml.pep.cluster.proxy.clear', category: 'authorization',
    label: 'A remote PEP cluster\'s reverse-proxy configuration was removed' },

  // TRANSACTION REPLAY PROTECTION (#2447). The target of a request row is
  // the hash of the identifier. A sweep's target is the table, with the
  // count in the detail. None of these rows carries the identifier.
  { action: 'transaction.created', category: 'transaction',
    label: 'A transaction identifier was created' },
  { action: 'transaction.redeemed', category: 'transaction',
    label: 'A transaction identifier was redeemed' },
  { action: 'transaction.completed', category: 'transaction',
    label: 'A redeemed transaction completed' },
  { action: 'transaction.failed', category: 'transaction',
    label: 'A redeemed transaction failed' },
  { action: 'transaction.revoked', category: 'transaction',
    label: 'A transaction identifier was revoked before it was used' },
  { action: 'transaction.replay', category: 'transaction',
    label: 'A transaction identifier was presented again after it was used' },
  { action: 'transaction.context', category: 'transaction',
    label: 'A transaction identifier was presented for a different ' +
           'operation' },
  { action: 'transaction.unavailable', category: 'transaction',
    label: 'The transaction registry could not be asked' },
  // #2482: an identifier the registry holds no row for. It was audited as
  // `transaction.unavailable` until then, which an outage alarm reads.
  { action: 'transaction.missing', category: 'transaction',
    label: 'A marked operation ran without a transaction identifier' },
  { action: 'transaction.unknown', category: 'transaction',
    label: 'A transaction identifier the registry does not hold was ' +
           'presented' },
  { action: 'transaction.expired', category: 'transaction',
    label: 'Issued transaction identifiers passed their lifetime' },
  { action: 'transaction.retired', category: 'transaction',
    label: 'Pending transaction redemptions were retired' }
];

const CATEGORY_OF_ACTION = {};
ACTIONS.forEach(function (entry) {
  CATEGORY_OF_ACTION[entry.action] = entry.category;
});

// The three outcomes, and they are three rather than two because "refused" and
// "broke" are different facts about this service: a 400 is this service working
// correctly and saying no, a 500 is this service failing. Collapsing them into
// !ok would make the one row worth paging somebody about look like the fifty
// rows that are a client getting its parameters wrong.
/**
 * The three outcomes an event can have: `success`, `refused` (this service
 * saying no) and `error` (this service failing).
 */
const OUTCOMES = ['success', 'refused', 'error'];

// ---------------------------------------------------------------------------
// The store.
//
// An array used as a ring: newest at the end, oldest shifted off when the cap
// is reached. `shift()` on a JS array is O(n), which on a 5,000-element array
// of small objects is a few microseconds and happens once per event past the
// cap — measurably nothing here, and the alternative (a real circular buffer
// with a head index) is more code to get the ordering wrong in.
//
// `seq` is NEVER reused — not across a trim, a restart, or the processes of
// one service (#465, `common/seq_allocator.ts`) — and it rises within each
// process. That is what makes the number on a row a stable name for that
// event, where a row index would silently mean a different event as soon as
// anything was dropped. It is NOT one order across processes: a reader
// resumes by time (`at`), with `seq` as the tie-break.
// ---------------------------------------------------------------------------
// PER TRUST REALM. `realms.arr()` is a array that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain array it replaced. See common/realms.js.
// IN SEGMENTS OF 32 SINCE 2026-09-14 (#46): one row for the whole ring was
// 2.3 MB sealed, written and read back by every other node on every request
// once a cluster barrier held responses for their commit. realms.js's
// segmentedArr() argues it, including the one segment of already-dropped
// events a stored copy can carry — which merged() below trims.
// OTHER PROCESSES' SEGMENTS ARE READ WHEN THE PAGE IS DRAWN (2026-10-21,
// #820): `contributionsOnRead`, and `fresh()` below. Every event rewrote a
// sealed segment every other process read, opened and parsed — about 5,000
// rows a minute in each of 8081's nine processes under a password load —
// and the only reader of what they held is the audit page.
// NOT PERSISTED HERE SINCE #1616 (ASVS 5.0.0 16.4.2). This is the ring of
// the events THIS process recorded, in memory; where minted state persists
// each event is ALSO one sealed row of `sts_audit`, the append-only table
// (`persistence/audit_store.js`), and that table — every process's rows —
// is what `fresh()` reads and `merged()` shows. The segments this ring was
// written as until then are `legacyEvents` below, read once to be copied.
const events = realms.arr();

// THE OLD RING, READ ONCE (#1616). Declared under its old handle and its old
// shape so that the minted restore still finds this process's segments and
// the fan-in still reads the other processes', for `migrateLegacy()` to copy
// into `sts_audit` and then remove. Nothing is pushed here any more.
const legacyEvents = realms.arr({ persist: 'audit.events', merge: 'own',
                                  segment: 32, contributionsOnRead: true });

// THE STORED ROWS `fresh()` READ (#1616): a realm's newest `audit.maxEvents`
// rows of `sts_audit`, every process's, opened, newest first as read. Not
// persisted: it is a copy of the table, refreshed when a page is drawn.
const stored = realms.obj(function () {
  return { rows: null };
});

// ---------------------------------------------------------------------
// PER TRUST REALM, like the ring above it. A sequence number shared between
// realms would make one realm's rows non-contiguous — which is the one thing
// `seq` promises not to be — and a `recorded` counting every realm's events
// beside a list holding one realm's would misreport whether the cap has bitten.
// `realms.obj(factory)` is a plain object per realm, so `nums.seq++` works
// exactly as the bindings it replaced did.
// ---------------------------------------------------------------------
// PERSISTED WITH THE RING, and it has to be the two together. `nums.seq` is
// the counter a SINGLE-WRITER store numbers with (`seq_allocator.ts` hands
// out leased numbers wherever the store is shared, #465), and a restored ring
// beside one that went back to 0 would renumber every event written
// afterwards on top of ones already read.
// `head` (ASVS 5.0.0 16.4.2) is the checksum of the newest row this process
// wrote in this realm, `headSeq` its seq and `headMac` a keyed checksum over
// the two: what a row deleted from the END of the ring is found by, where the
// chain on each row finds one deleted from the middle.
// `linked` (#3625) is the hash of the newest `linked` event: a protocol's own
// chain, of its own events and with no key, so an outsider can replay it.
const nums = realms.obj(function () {
  return { seq: 0, recorded: 0, head: '', headSeq: 0, headMac: '',
           linked: '' };
// `independent` (#1590): the log's numbers are no request's change, as its
// rows are not.
}, { persist: 'audit.nums', merge: 'own', contributionsOnRead: true,
     independent: 'an audit row recorded was recorded' });


let dropped = 0;

// The events of each realm that the count dropped before their period ended.
const early = realms.obj(function () {
  return { dropped: 0 };
});

const DAY_MS = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// AN INCIDENT ID IS THE seq OF THE ROW THE REQUEST WILL BE RECORDED AS
// (#1326, rcbj, 2026-11-05). An error page prints it so that a person can
// hand an operator one number, and the operator finds the row on the audit
// page by it. The row is written by `recordHttp()` when the response ends,
// after the page is drawn, so the number is RESERVED while drawing and
// carried to the row on the response under a Symbol (`error_codes.js`'s
// arrangement for the error code, and for its reasons).
//
// **THE RESERVATION AND THE ROW MUST BE ONE SYNCHRONOUS RUN.** `seq` rises
// within each process, and `audit_export.ts`'s cursor relies on it: a row
// pushed after another row with a higher number would be skipped as already
// sent. A page reserves its number immediately before `res.send()`, and
// `app.js`'s call log records the row inside `res.end()` in the same tick, so
// no other row of this process can be numbered in between. Do not reserve and
// then await anything.
//
// **USED ONCE.** `recordHttp()` takes the number off the response, so the
// second row a refused commit writes for the same response (#351) is numbered
// as usual rather than sharing it.
// ---------------------------------------------------------------------------
const INCIDENT = Symbol.for('iya-sts.auditIncident');

// The next number this realm's rows are given, wherever it comes from.
function nextSeq() {
  log.debug("Entering nextSeq().");
  const seq = seqAllocator.next('audit', function () {
    nums.seq++;
    return nums.seq;
  });
  log.debug("Leaving nextSeq().");
  return seq;
}

/**
 * Reserves the `seq` the response's audit row will carry, and returns it: the
 * incident ID an error page prints. Calling it again returns the same number.
 * Must be followed, in the same synchronous run, by the response being sent.
 *
 * @param res - the response the page is about to be sent on
 * @returns the reserved number, or 0 where none could be reserved
 */
function reserveIncident(res) {
  log.debug("Entering reserveIncident().");
  if (!res || typeof res !== 'object') {
    log.debug("Leaving reserveIncident(). No response.");
    return 0;
  }
  if (res[INCIDENT]) {
    log.debug("Leaving reserveIncident(). Already reserved.");
    return res[INCIDENT];
  }
  try {
    const seq = Number(nextSeq());
    Object.defineProperty(res, INCIDENT, { value: seq, writable: true,
                                           configurable: true,
                                           enumerable: false });
    log.debug("Leaving reserveIncident(). " + seq);
    return seq;
  } catch (e) {
    // A page that cannot number its incident still draws: the row is then
    // numbered as usual, and the page says it has no incident ID.
    log.debug("Caught in reserveIncident(): " + ((e && e.message) || e));
    log.debug("Leaving reserveIncident(). None.");
    return 0;
  }
}

// The reserved number, taken off the response so it is used once; 0 for none.
function takeIncident(res) {
  log.debug("Entering takeIncident().");
  const seq = (res && typeof res === 'object' && res[INCIDENT]) || 0;
  if (seq) {
    res[INCIDENT] = 0;
  }
  log.debug("Leaving takeIncident().");
  return seq;
}

// ---------------------------------------------------------------------------
// WHO, for an HTTP event — and why it arrives through a slot.
//
// The interesting column on an admin row is the person who was signed in when
// they posted the form, and only authn.js knows that: it owns the session
// cookie and the session store. But authn.js requires app.js, app.js requires
// THIS file, and a require in the other direction would close the loop — node
// would hand back a half-initialised module whose exports are undefined, and
// the symptom would arrive later as something that is not a function.
//
// So the direction is inverted, the same way helpers.js's setJwtRecorder and
// admin_stats.js's setUserObserver are: this file offers a slot and authn.js
// fills it at ITS require time. It stays null in a process that never loaded
// that module, and every HTTP event then simply has no actor — which is a
// weaker log and not a broken one.
//
// The resolver must not have side effects and must not throw. A throw is caught
// anyway, because a session lookup must never be able to fail a request.
// ---------------------------------------------------------------------------
let actorResolver = null;
// The session the actor acted as (#561), filled beside it by the same
// module: with several signed-in accounts in one browser a row names the
// account the request resolved to, and this says which of its sessions.
// The same contract — no side effects, never throws, '' for none.
let actorSessionResolver = null;

// ---------------------------------------------------------------------------
// WHERE THE ACT CAME FROM: THE CLIENT'S ADDRESS ON EVERY ROW (2026-09-18).
//
// **This reverses a decision this file made when it was written**, which was
// that a row carries the CHANNEL and never the address, because "a mock
// behind a compose bridge reports the bridge". That reason stopped being true
// on 2026-09-14: `common/client_address.js` resolves the client through the
// proxies a deployment names (`global.trustedProxies`, the right-most
// untrusted `X-Forwarded-For` hop), a request worker is told the address its
// front process resolved, and `common/proxy_protocol.ts` puts a load
// balancer's PROXY header on the socket. What is left of the old caveat is
// true of every log anywhere: behind a NAT, or on a laptop's compose bridge
// with no proxy named, the address is the nearest hop that did not say who it
// forwarded for. An authentication, an attempted sign-in, a consent and a
// sign-out with nobody's address on them were the rows an operator most
// needed it on.
//
// **IT IS AMBIENT, like the realm, and not a parameter.** Two hundred audit
// calls across forty files are made deep inside handlers that were never
// handed a request — `admin_stats.recordAuthentication()`, the session store,
// the consent register — and threading one through each would be two hundred
// chances to forget. So an entry point enters a SOURCE for the work it runs:
//
//   * `common/app.js`, for every HTTP request, with the request itself — the
//     address is resolved from it only when a row is actually written;
//   * the directory, around every LDAP operation handler, with the socket's
//     peer (a request worker gets it on the connection stub);
//   * the KDC, around each message on TCP 88 and UDP 88, with the peer.
//
// A caller that knows better passes `address` on the event and wins. A row
// written outside any source — a timer, an expiry, a background delivery, a
// seed at start-up — has no address, which is the truth: nobody sent it.
// ---------------------------------------------------------------------------
const sources = new AsyncLocalStorage();

// Run `fn` with `source` ambient: `{ req }` for an HTTP request, or
// `{ address }` for a raw socket, or `{ actor }` for a scheduler job's body
// (#2050, `currentActor()`). Returns what `fn` returns.
/**
 * Runs a function with a source ambient, so every row written inside it carries
 * that source's address.
 *
 * @param source - `{ req }` for an HTTP request, or `{ address }` for a raw
 *   socket
 * @param fn - the work to run
 * @returns what `fn` returns
 */
function withSource(source, fn) {
  log.debug("Entering withSource().");
  log.debug("Leaving withSource().");
  return sources.run(Object.assign({}, source || {}), fn);
}

// An address as a row holds it: `::ffff:` taken off an IPv4 client on a
// dual-stack socket, and `client_address.js`'s 'unknown' held as '' — a row
// with no address says nothing, which is what 'unknown' means.
function addressText(raw) {
  log.debug("Entering addressText().");
  const text = clientAddress.normalise(raw);
  log.debug("Leaving addressText().");
  return text === 'unknown' ? '' : text;
}

// The address of the source this row is being written inside, or ''.
// EXPORTED as `currentAddress()` (2026-09-19) for the one other record that
// lists acts per person — `admin_stats.js`'s authentication events, drawn on
// /admin/users — so the two answer from ONE source and cannot disagree about
// where a sign-in came from.
// Resolved once per source and kept on it, so a request that writes three
// rows asks `client_address.js` once.
/**
 * Returns the client address of the ambient source, resolved once per source;
 * exported as `currentAddress`.
 *
 * @returns the address, or '' outside any source
 */
function ambientAddress() {
  log.debug("Entering ambientAddress().");
  const source = sources.getStore();
  if (!source) {
    log.debug("Leaving ambientAddress(). No source.");
    return '';
  }
  if (source.resolved === undefined) {
    try {
      source.resolved = addressText(source.req
        ? clientAddress.clientAddressOf(source.req) : source.address);
    } catch (e) {
      log.debug("Caught in ambientAddress(): " + ((e && e.message) || e));
      // An address that could not be worked out is a row without one, never
      // a request that failed — see the header's third rule.
      source.resolved = '';
    }
  }
  log.debug("Leaving ambientAddress().");
  return source.resolved;
}

// The express request of the source this code is running inside, or null
// (#62 P0, 2026-09-22): for `authn/`'s authentication event, which has to say
// which browser and which TLS stack a sign-in came from at every door —
// including the ones that do not hand `startSession()` their request.
/**
 * Returns the express request of the ambient source; exported as
 * `currentRequest`.
 *
 * @returns the request, or null
 */
function ambientRequest() {
  log.debug("Entering ambientRequest().");
  const source = sources.getStore();
  log.debug("Leaving ambientRequest().");
  return (source && source.req) || null;
}

/**
 * The stable session id of a request, or '' (#1332). The error page's
 * diagnostics ask this of the ambient request. Never throws.
 *
 * @param req - the request, or null
 * @returns the sid, or ''
 */
function sessionIdOf(req) {
  log.debug("Entering sessionIdOf().");
  const sid = req ? actorSessionOfRequest(req) : '';
  log.debug("Leaving sessionIdOf().");
  return sid;
}

/**
 * Installs the function that names the signed-in user of an HTTP request, for
 * `recordHttp()`.
 *
 * @param fn - a function from a request to the actor's name
 */
function setActorResolver(fn) {
  log.debug("Entering setActorResolver().");
  actorResolver = fn;
  log.debug("An audit actor resolver was installed; HTTP events will now " +
            "name the signed-in user where there is one.");
  log.debug("Leaving setActorResolver().");
}

/**
 * Installs the function that names the session an HTTP request acted as
 * (#561, #1332). `record()` and `recordHttp()` put that sid in
 * `detail.sessionId` whatever `authn.multipleAccounts` says.
 *
 * @param fn - a function from a request to a session id, '' for none
 */
function setActorSessionResolver(fn) {
  log.debug("Entering setActorSessionResolver().");
  actorSessionResolver = fn;
  log.debug("Leaving setActorSessionResolver().");
}

// The session id the resolver names, or ''. Never throws.
function actorSessionOfRequest(req) {
  log.debug("Entering actorSessionOfRequest().");
  if (!actorSessionResolver) {
    log.debug("Leaving actorSessionOfRequest(). No resolver.");
    return '';
  }
  try {
    const sid = String(actorSessionResolver(req) || '');
    log.debug("Leaving actorSessionOfRequest().");
    return sid;
  } catch (e) {
    // The actor resolver's reason: a nicety on a row must not fail the
    // request it decorates.
    log.error(errorCodes.tag('STS-REG-0047') + 'the audit actor session ' +
              'resolver threw and was ignored: ' + e.message);
    log.debug("Leaving actorSessionOfRequest(). Threw.");
    return '';
  }
}

// WHO IS DOING THE WORK THIS CODE RUNS INSIDE (#2050), for a row written
// as a CONSEQUENCE of it — a certificate revoked because a write took it off
// an entry — where the code that writes the row was handed no request. The
// same answer `recordHttp()` gives the request's own row: the management
// and account APIs' token subject (`res.locals.apiCaller`, which the
// console's calls to `/admin-api` carry too), SCIM's authenticated client
// (`req.scimAuth.principal`, the actor of SCIM's own rows), and otherwise
// the resolver's signed-in user. A job's source names the job
// (`cluster/scheduler.ts`, `job:<id>`). '' outside any source, or for a
// request nobody authenticated.
/**
 * The actor of the ambient source; exported as `currentActor`.
 *
 * @returns the actor, or ''
 */
function ambientActor() {
  log.debug("Entering ambientActor().");
  const source = sources.getStore();
  if (!source) {
    log.debug("Leaving ambientActor(). No source.");
    return '';
  }
  if (source.actor) {
    log.debug("Leaving ambientActor(). The source names one.");
    return String(source.actor);
  }
  const req = source.req;
  if (!req) {
    log.debug("Leaving ambientActor(). A socket's source.");
    return '';
  }
  const res = req.res;
  const caller = res && res.locals && res.locals.apiCaller;
  if (caller && caller.name) {
    log.debug("Leaving ambientActor(). The API's caller.");
    return String(caller.name);
  }
  if (req.scimAuth && req.scimAuth.principal) {
    log.debug("Leaving ambientActor(). The SCIM client.");
    return String(req.scimAuth.principal);
  }
  log.debug("Leaving ambientActor(). The resolver's.");
  return actorOfRequest(req);
}

function actorOfRequest(req) {
  log.debug("Entering actorOfRequest().");
  if (!actorResolver) {
    log.debug("Leaving actorOfRequest().");
    return '';
  }
  try {
    log.debug("Leaving actorOfRequest().");
    return String(actorResolver(req) || '');
  } catch (e) {
    // Swallowed with a reason: the actor is a nicety on an audit row and the
    // request it decorates is real work. A session store that throws must not
    // turn a working endpoint into a 500.
    log.error(errorCodes.tag('STS-REG-0047') + 'the audit actor resolver ' +
                                               'threw and was ignored: ' +
              e.message);
    log.debug("Leaving actorOfRequest().");
    return '';
  }
}

// ---------------------------------------------------------------------------
// Recording one event.
//
// Everything is optional and nothing here throws, which is the whole contract:
// the callers are the KDC, the directory and the express call log, and none of
// them may fail because a statistics module did.
//
// `detail` is a flat object of small facts. It is capped in both directions —
// how many keys, and how long each value may be — because it is the one part of
// an event a caller fills freely, and an unbounded string on an unbounded
// number of events is the memory leak the cap above exists to prevent, arriving
// through the side door.
// ---------------------------------------------------------------------------
const CommonProperties = require('./properties');
const MAX_DETAIL_KEYS = CommonProperties.MAX_DETAIL_KEYS;

const MAX_DETAIL_LENGTH = CommonProperties.MAX_DETAIL_LENGTH;

const MAX_SUMMARY_LENGTH = CommonProperties.MAX_SUMMARY_LENGTH;

function trimmed(value, limit) {
  log.debug("Entering trimmed().");
  const text = String(value == null ? '' : value);
  if (text.length <= limit) {
    log.debug("Leaving trimmed().");
    return text;
  }
  log.debug("Leaving trimmed().");
  // Named rather than silently cut: a value that ends mid-word reads as data
  // that was always like that, which is how a truncation becomes a bug report.
  return text.slice(0, limit) + '… (' + text.length + ' characters)';
}

function detailOf(source) {
  log.debug("Entering detailOf().");
  const out = {};
  const keys = Object.keys(source || {});
  keys.slice(0, MAX_DETAIL_KEYS).forEach(function (key) {
    const value = source[key];
    if (value === null || value === undefined || value === '') return;
    if (typeof value === 'number' || typeof value === 'boolean') {
      out[key] = value;
      return;
    }
    out[key] = trimmed(value, MAX_DETAIL_LENGTH);
  });
  if (keys.length > MAX_DETAIL_KEYS) {
    out['(more)'] = (keys.length - MAX_DETAIL_KEYS) + ' further field(s) not ' +
                                                      'kept';
  }
  log.debug("Leaving detailOf().");
  return out;
}

// The detail a row stores, with the ambient browser's stable sid
// attached when the caller did not name one and there is room (#1332).
//
// A string detail is the summary, or `note` beside a summary of its own;
// the sid is added beside that and the sentence is not passed to
// `detailOf()`, which would keep it as character keys. A caller-supplied
// `sessionId` is kept, including an empty one: a sign-out names the
// session that ended, not the browser that recorded the row. A detail
// that already holds MAX_DETAIL_KEYS keys is left alone — the HTTP row
// of the same request still carries the sid, and raising the cap would
// move every other row's `(more)`.
function sessionDetail(info) {
  log.debug("Entering sessionDetail().");
  const given = info ? info.detail : undefined;
  const object = !!given && typeof given === 'object' &&
                 !Array.isArray(given);
  if (object &&
      Object.prototype.hasOwnProperty.call(given, 'sessionId')) {
    log.debug("Leaving sessionDetail(). Already named.");
    return given;
  }
  const req = ambientRequest();
  const sid = req ? actorSessionOfRequest(req) : '';
  if (!sid) {
    log.debug("Leaving sessionDetail(). No session.");
    return given;
  }
  if (typeof given === 'string') {
    const attached = info.summary
      ? { note: given, sessionId: sid } : { sessionId: sid };
    log.debug("Leaving sessionDetail(). On a sentence.");
    return attached;
  }
  if (given != null && !object) {
    log.debug("Leaving sessionDetail(). Not an object.");
    return given;
  }
  const base = object ? given : {};
  if (Object.keys(base).length >= MAX_DETAIL_KEYS) {
    log.debug("Leaving sessionDetail(). Full.");
    return given;
  }
  const copy = Object.assign({}, base);
  copy.sessionId = sid;
  log.debug("Leaving sessionDetail().");
  return copy;
}

// THE REALM OF AN ACTOR WHO IS NOT OF THIS ONE (#539). A row is in the log of
// the realm it is about, and says `actorRealm` in its detail where the actor
// is of another. Read off the caller the gate verified, and only where the
// row's actor IS that caller.
function actorRealmOf(info) {
  log.debug("Entering actorRealmOf().");
  const req = ambientRequest();
  const res = req && req.res;
  const caller = (info && info.caller) ||
    (res && res.locals && res.locals.apiCaller);
  const realm = String((caller && caller.realm) || '');
  const other = !!realm && !!(info && info.actor) &&
    String(info.actor) === String(caller.name || '') &&
    realm !== realms.currentId();
  log.debug("Leaving actorRealmOf(). " + other);
  return other ? realm : '';
}

// What `record()` stores. A string the caller passed, and that
// `sessionDetail()` did not turn into an object, stays today's reading:
// the summary, or `note` beside one.
function storedDetail(info) {
  log.debug("Entering storedDetail().");
  const given = info ? info.detail : undefined;
  const attached = sessionDetail(info);
  const realm = actorRealmOf(info);
  if (typeof given === 'string' && attached === given) {
    const out = info.summary ? detailOf({ note: given }) : {};
    if (realm) {
      out.actorRealm = realm;
    }
    log.debug("Leaving storedDetail(). A sentence.");
    return out;
  }
  const out = detailOf(attached);
  if (realm) {
    out.actorRealm = realm;
  }
  log.debug("Leaving storedDetail().");
  return out;
}

// Whether every event reaches the append-only table, which keeps what this
// ring lets go of.
function tableKeeps() {
  log.debug("Entering tableKeeps().");
  let keeps = false;
  try {
    keeps = require('../persistence/audit_store').active() === true;
  } catch (e) {
    log.debug("Caught in tableKeeps(): " + ((e && e.message) || e));
  }
  log.debug("Leaving tableKeeps(). " + keeps);
  return keeps;
}

// AN EVENT THE COUNT DROPPED BEFORE ITS PERIOD ENDED (#3028, section 23),
// where this ring is the only copy. Counted, and logged for the first: a
// line per event would be one per request once the ring is full.
function noteEarly(row) {
  log.debug("Entering noteEarly().");
  const days = Number(config.value('audit.retentionDays'));
  if (days > 0 && Number((row || {}).at) > Date.now() - days * DAY_MS &&
      !tableKeeps()) {
    early.dropped++;
    if (early.dropped === 1) {
      log.warn(errorCodes.tag('STS-AGENT-0719') + 'audit: events are being ' +
               'dropped before audit.retentionDays: the log is not stored ' +
               'in a database, and holds audit.maxEvents of them.');
    }
  }
  log.debug("Leaving noteEarly().");
}

// Drop as many of the oldest events as the cap now requires. A LOOP rather than
// a single shift, because `audit.maxEvents` is a runtime setting: lowering it
// from 5,000 to 100 has to take effect on the next event rather than one row
// per event for the next 4,900.
function trimToCap() {
  log.debug("Entering trimToCap().");
  const cap = Math.max(1, parseInt(maxEvents(), 10) || 1);
  while (events.length > cap) {
    const gone = events.shift();
    dropped++;
    noteEarly(gone);
  }
  log.debug("Leaving trimToCap().");
}

// AN AUDIT ROW IS NEVER ROLLED BACK (ASVS 5.0.0 2.3.3 and 16, #1590 P1):
// an attempt is a fact whether or not the operation that made it stands,
// and the row's number and the chain's head are counters a rollback would
// reuse. Written outside the caller's unit of work.
// A ROLLED-BACK OPERATION IS RECORDED ONCE (ASVS 5.0.0 2.3.3, #1590 P6).
// The rows its steps wrote stand, because each attempt is a fact, so a
// reader who finds a `created` row must also be able to find that the
// operation it belonged to was undone. One row per top-level unit that
// had written, naming the operation and the reason.
writeScope.onRolledBack(function auditRolledBack(info) {
  log.debug("Entering auditRolledBack().");
  record({
    action: 'persistence.unit-rolled-back',
    category: 'service',
    outcome: 'error',
    errorCode: info.code || 'STS-STORE-0201',
    protocol: 'persistence',
    channel: 'internal',
    target: String(info.name || 'an operation'),
    detail: 'The operation ' + String(info.name || '') + ' was rolled back ' +
      'because ' + String(info.why || 'it failed') + '; ' +
      (info.writes < 0 ? 'more writes than are counted'
        : String(info.writes) + ' write(s)') + ' of it were undone, and ' +
      'any row this log holds of its steps records an attempt that does ' +
      'not stand. #1590.'
  });
  log.debug("Leaving auditRolledBack().");
});

function record(event) {
  log.debug("Entering record().");
  const row = writeScope.independent(function () {
    return recordRow(event);
  });
  log.debug("Leaving record().");
  return row;
}

function recordRow(event) {
  log.debug("Entering recordRow().");
  let info = event || {};
  // AN EVENT OF A CHAIN OF ITS OWN (#3625, `oauth-oidc/kaif_audit.ts`): it is
  // told the hash before it and answers its detail and its own hash. One
  // synchronous run, so no two events have the same one before them.
  if (typeof info.linked === 'function') {
    const made = info.linked(String(nums.linked || ''));
    info = Object.assign({}, info, { detail: made.detail });
    nums.linked = String(made.hash);
  }
  const action = String(info.action || 'protocol.call');
  const category = CATEGORY_OF_ACTION[action] ||
                   String(info.category || 'protocol');
  const now = Date.now();
  // THE ERROR CODE, and it changes one default. A row that names a failure
  // condition and says nothing about its outcome is a refusal rather than a
  // success — defaulting it to success would put a failure in the success
  // count on /admin/metrics with its own code beside it saying otherwise.
  const errorCode = info.errorCode ? trimmed(info.errorCode, 40) : '';
  if (errorCode && !errorCodes.isKnown(errorCode)) {
    log.warn('an audit event carried an unregistered error code, ' + errorCode +
             '; it is recorded as given. Add it to common/error_codes.js.');
  }
  const outcome = OUTCOMES.indexOf(info.outcome) >= 0
    ? info.outcome : (errorCode ? 'refused' : 'success');
  nums.recorded++;
  const row = {
    // UNIQUE ACROSS EVERY PROCESS OF THE SERVICE (#465): a number from this
    // process's block leased from the store, or this realm's own counter
    // where there is one writer. See common/seq_allocator.ts.
    // OR THE NUMBER AN ERROR PAGE RESERVED FOR IT (#1326), see
    // `reserveIncident()`.
    seq: (Number.isInteger(info.seq) && info.seq > 0) ? info.seq : nextSeq(),
    // WHICH PROCESS RECORDED IT (#465) — its stable origin in the store, or
    // '' with no shared store — the tie-break merged() sorts on.
    origin: processOrigin(),
    at: now,
    category: category,
    action: action,
    // Defaulted to success rather than to '' because most events here are
    // things that happened; a refusal is the one that has to say so.
    outcome: outcome,
    // Which failure condition this row is about, from common/error_codes.js,
    // or '' for a row that is not a failure. It leads the summary as well, so
    // the console's free-text search and a reader scanning the column both
    // find it without knowing the field exists.
    errorCode: errorCode,
    // The normalised local name where a caller had one (`alice`), so that a row
    // here and a row on /admin/users name the same person. Never computed in
    // this file — see the header: admin_stats.js owns that normalisation and
    // this module cannot require it back.
    actor: trimmed(info.actor || '', MAX_DETAIL_LENGTH),
    // The identity exactly as it was presented, when that differs — a bind DN,
    // a Kerberos principal, an X.509 subject. Both are shown, because the
    // collapse from one to the other is a thing an auditor has to be able to
    // see rather than infer.
    actorForm: trimmed(info.actorForm || '', MAX_DETAIL_LENGTH),
    // What it was done to: a DN, a path, a session id, a jti.
    target: trimmed(info.target || '', MAX_DETAIL_LENGTH),
    // Which family, where one applies. Free text on purpose: the sixteen
    // families here already spell themselves differently in the places this is
    // read from, and forcing them into an enum would mean a lookup table that
    // silently drops the seventeenth.
    protocol: trimmed(info.protocol || '', 60),
    // How it came in: 'http', 'ldap', 'ldaps', 'kerberos', 'grpc', 'tls',
    // 'console', 'internal', 'none' (an expiry), or '' where the recording
    // site named none. mgmt-api/admin_api_spec.ts enumerates them; a new
    // value needs a row there.
    channel: trimmed(info.channel || '', 40),
    // AND FROM WHOM (2026-09-18): the client's IP address, as the caller gave
    // it or as the ambient source says — see withSource() above. '' for
    // something nobody sent.
    address: trimmed(info.address ? addressText(info.address)
      : ambientAddress(), 64),
    // A DETAIL GIVEN AS A SENTENCE IS THE SUMMARY (2026-10-12). Several
    // callers pass `detail: '<what happened>'`, and detailOf() reads its
    // argument's keys — so a string became {"0":"a","1":"d",…} and the row's
    // summary was empty. Without a summary of its own the sentence IS the
    // summary; beside one it is kept as `note`. The session id is attached
    // in `storedDetail()` and does not replace that sentence.
    summary: trimmed((errorCode ? errorCodes.tag(errorCode) : '') +
                     (info.summary ||
                      (typeof info.detail === 'string' ? info.detail : '')),
                     MAX_SUMMARY_LENGTH),
    detail: storedDetail(info)
  };
  // THE CHAIN (ASVS 5.0.0 16.4.2): the checksum of the row this process wrote
  // before it in this realm, covered by this row's own checksum. A row taken
  // out of the middle leaves the next one naming a checksum nobody holds.
  row.prev = String(nums.head || '');
  row.mac = rowMac(row);
  if (row.mac) {
    nums.head = row.mac;
    nums.headSeq = row.seq;
    nums.headMac = headMac(row.origin, row.seq, row.mac);
  } else {
    nums.head = '';
    nums.headSeq = 0;
    nums.headMac = '';
  }
  events.push(row);
  trimToCap();
  // AND TO THE APPEND-ONLY TABLE (#1616), where minted state persists: one
  // sealed row, written with the rest of this burst. Lazily: the store is a
  // persistence module, and this file is required by most of the service.
  try {
    require('../persistence/audit_store').append(realms.currentId(), row);
  } catch (e) {
    log.debug("Caught in record(): " + ((e && e.message) || e));
    // The row stays in this process's ring; recording never fails an act.
  }
  // `summarised: true` (2026-09-17, #36 follow-up): the caller logs a
  // PERIODIC SUMMARY of these rows by code instead — the standing rule that a
  // storm of one kind of failure (a relying party that is down, and every
  // Logout Token to it dead-lettered) is a line a minute, not a line an event.
  // The row still carries its code and is still filterable on /admin/audit.
  if (errorCode && info.summarised !== true) {
    logFailure(row);
  }
  log.debug("Leaving recordRow().");
  return row;
}

// ---------------------------------------------------------------------------
// THE LOG LINE FOR A ROW THAT CARRIES AN ERROR CODE.
//
// The audit ring is capped and per process, and held in memory only unless
// minted state persists (product mode on postgres); the service log is what a
// container's operator reads and what outlives a restart everywhere. So every
// row naming a failure writes ONE line there too, with the code at the front.
// It is written here rather than at each failure site so that the two records cannot
// disagree about which code a failure had — and so that a site marking a code
// does not also have to remember to log it.
//
// A refusal is `info`: it is this service working and saying no, and most of
// them are a client under test getting something wrong on purpose. An `error`
// is this service failing, and is logged as one. Nothing is added that is not
// already on the row, which carries no credential by construction.
// ---------------------------------------------------------------------------
function logFailure(row) {
  log.debug("Entering logFailure().");
  const line = row.summary + (row.target ? ' (' + row.target + ')' : '') +
               (row.actor ? ' actor=' + row.actor : '') +
               (row.address ? ' from=' + row.address : '') +
               ' action=' + row.action + ' outcome=' + row.outcome;
  if (row.outcome === 'error') {
    // error-code: none — the line IS the failure's record and leads with its code
    log.error(line);
    log.debug("Leaving logFailure().");
    return;
  }
  log.info(line);
  log.debug("Leaving logFailure().");
}

// ---------------------------------------------------------------------------
// failure(code, event) — a row whose whole point is the error code.
//
// For a failure that is not an HTTP response the call log already records: a
// refusal on a raw socket, an outbound request that failed, a background task,
// a store that could not be written. `action` defaults to `protocol.failure`;
// a caller whose failure belongs to no request passes `service.failure`. It
// cannot throw, because it is audit().
// ---------------------------------------------------------------------------
/**
 * Records a row whose whole point is its error code: a failure that no HTTP
 * response records.
 *
 * @param code - the error code
 * @param event - the rest of the event; `action` defaults to `protocol.failure`
 * @returns the row written, or null
 */
function failure(code, event) {
  log.debug("Entering failure().");
  const info = Object.assign({}, event || {});
  info.errorCode = code;
  if (!info.action) {
    info.action = 'protocol.failure';
  }
  log.debug("Leaving failure().");
  return audit(info);
}

// The public entry point. Wrapped so that a caller cannot be broken by a defect
// in here — see the header. Every recording site in this service calls THIS and
// not record() above.
/**
 * Records one event; the entry point every recording site calls (also exported
 * as `record`). Never throws.
 *
 * A row carrying an error code defaults to `refused` and writes one log line.
 * No credential is ever recorded.
 *
 * @param event - `action`, `outcome`, `errorCode`, `actor`, `actorForm`,
 *   `target`, `protocol`, `channel`, `address`, `summary`, `detail`, and
 *   `summarised` to suppress the log line
 * @returns the row written, or null when it could not be recorded (logged under
 *   STS-REG-0048)
 */
// A KEYED CHECKSUM ON EVERY ROW (#1552, ASVS 5.0.0 16.4.2). The key is not in
// the database, so somebody able to rewrite a row there cannot make the
// checksum agree. `verifyIntegrity()` is what reads it. A row with no checksum
// was written with no key-encryption key in the process.
// A row written before the chain (no `prev` member) was checksummed without
// it, and is checked the way it was written.
const LEGACY_MAC_FIELDS = ['seq', 'origin', 'at', 'category', 'action', 'actor',
                           'actorForm', 'target', 'outcome', 'summary',
                           'address', 'errorCode'];
const MAC_FIELDS = LEGACY_MAC_FIELDS.concat(['prev']);

function rowMac(row) {
  log.debug("Entering rowMac().");
  let mac = '';
  const fields = row.prev === undefined ? LEGACY_MAC_FIELDS : MAC_FIELDS;
  try {
    mac = String(require('./keystore').keyedDigest('audit-row',
      JSON.stringify(fields.map(function (key) {
        return row[key] === undefined ? null : row[key];
      }))) || '');
  } catch (e) {
    log.debug("Caught in rowMac(): " + ((e && e.message) || e));
  }
  log.debug("Leaving rowMac().");
  return mac;
}

// The keyed checksum over the newest row's place: without the key, nobody who
// deletes the last rows can make the head name the row that is now last.
function headMac(origin, seq, mac) {
  log.debug("Entering headMac().");
  let out = '';
  try {
    out = String(require('./keystore').keyedDigest('audit-head',
      JSON.stringify([String(origin || ''), Number(seq) || 0,
                      String(mac || '')])) || '');
  } catch (e) {
    log.debug("Caught in headMac(): " + ((e && e.message) || e));
  }
  log.debug("Leaving headMac().");
  return out;
}

/**
 * Reports which of this realm's held audit rows no longer match their checksum,
 * where a row is missing between two held ones, and whether this process's
 * newest rows are still there (ASVS 5.0.0 16.4.2).
 *
 * The oldest rows leave the ring by design, at `audit.maxEvents`; what is
 * checked is that nothing left any other way.
 *
 * @param held - the rows to check, this realm's held rows when left out (a
 *   test passes a copy with rows taken away)
 * @returns `{ checked, unsigned, altered, missing, head }`: `altered` the
 *   seq of each row that no longer matches, `missing` each gap as
 *   `{ origin, after, before }`, and `head` `intact`, `truncated`, `altered`
 *   or `none`
 */
function verifyIntegrity(held) {
  log.debug("Entering verifyIntegrity().");
  const out = { checked: 0, unsigned: 0, altered: [], missing: [],
                head: 'none' };
  const byOrigin = new Map();
  (Array.isArray(held) ? held : list()).forEach(function (row) {
    if (!row.mac) {
      out.unsigned += 1;
      return;
    }
    out.checked += 1;
    const again = rowMac(row);
    if (again && !constantTimeEquals(again, row.mac)) {
      out.altered.push(row.seq);
    }
    const origin = String(row.origin || '');
    if (!byOrigin.has(origin)) {
      byOrigin.set(origin, []);
    }
    byOrigin.get(origin).push(row);
  });
  // EACH PROCESS'S ROWS IN THE ORDER IT WROTE THEM, which is its seq order
  // (`reserveIncident()` keeps seq rising within a process).
  byOrigin.forEach(function (rows, origin) {
    rows.sort(function (a, b) {
      return (a.seq || 0) - (b.seq || 0);
    });
    for (let i = 1; i < rows.length; i++) {
      if (rows[i].prev !== undefined &&
          !constantTimeEquals(rows[i].prev, rows[i - 1].mac)) {
        out.missing.push({ origin: origin, after: rows[i - 1].seq,
                           before: rows[i].seq });
      }
    }
  });
  if (nums.head) {
    const own = byOrigin.get(String(processOrigin())) || [];
    const newest = own.length ? own[own.length - 1] : null;
    // Every checksum here is compared in constant time (ASVS 5.0.0
    // 11.2.4): a `!==` returns at the first differing character.
    if (!constantTimeEquals(headMac(processOrigin(), nums.headSeq, nums.head),
                            nums.headMac)) {
      out.head = 'altered';
    } else if (!newest || !constantTimeEquals(newest.mac, nums.head)) {
      out.head = 'truncated';
    } else {
      out.head = 'intact';
    }
  }
  log.debug("Leaving verifyIntegrity(). " + out.altered.length +
            " altered, " + out.missing.length + " gap(s), head " + out.head +
            ".");
  return out;
}

function audit(event) {
  log.debug("Entering audit().");
  try {
    log.debug("Leaving audit().");
    return record(event);
  } catch (e) {
    // Swallowed with a reason: the alternative is an audit log that can fail a
    // bind, revoke or token issuance, which is strictly worse than a missing
    // row. Logged at error so it is not invisible.
    log.error(errorCodes.tag('STS-REG-0048') + 'an audit event could not be ' +
              'recorded and was dropped: ' + e.message);
    log.debug("Leaving audit().");
    return null;
  }
}

// ---------------------------------------------------------------------------
// THE HTTP FUNNEL.
//
// One call from app.js's call log covers three of the categories — the
// console, the management API and every protocol endpoint — because that
// middleware is already the single place every answered request passes through.
// Three recording sites spread over forty route handlers would be three that
// drift and thirty-seven that were never added.
//
// The classification is HERE rather than in app.js so that the caller stays one
// line, and so that the rule about what counts as console access lives beside
// the vocabulary it uses.
// ---------------------------------------------------------------------------

// The action a form or a JSON body names, and NOTHING else out of that body.
//
// This is the one place an admin request body is read at all, and it is worth
// being explicit about why it is narrow: those bodies carry pasted JWTs (the
// tokens page revokes by pasted token), so anything more than the action name
// would put a live bearer credential on a page and in a JSON reply. The value
// is capped as well, because it is caller-supplied and reaches the console's
// markup.
const MAX_ACTION_LENGTH = CommonProperties.MAX_ACTION_LENGTH;

function actionOf(req) {
  log.debug("Entering actionOf().");
  const raw = typeof req.body === 'string' ? req.body : '';
  if (!raw) {
    log.debug("Leaving actionOf().");
    return '';
  }
  const type = String(req.headers['content-type'] || '');
  try {
    if (/json/i.test(type)) {
      const parsed = JSON.parse(raw);
      log.debug("Leaving actionOf().");
      return trimmed(parsed && parsed.action, MAX_ACTION_LENGTH);
    }
    log.debug("Leaving actionOf().");
    return trimmed(new URLSearchParams(raw).get('action') || '',
                   MAX_ACTION_LENGTH);
  } catch (e) {
    log.debug("Caught in actionOf(): " + ((e && e.message) || e));
    // Not a body this can read; the row simply has no action name on it. Not an
    // error worth a line — an unparseable body is already a 400 the row
    // records.
    log.debug("Leaving actionOf().");
    return '';
  }
}

// What a status code means as an outcome. See OUTCOMES above for why 4xx and
// 5xx are not one thing.
function outcomeOfStatus(status) {
  log.debug("Entering outcomeOfStatus().");
  const code = parseInt(status, 10) || 0;
  // 501 IS A REFUSAL, NOT A FAILURE (2026-11-10): this service answers it for
  // a feature switched off in the realm (`vcApi.enabled`, `scim.enabled`, …),
  // which is this service working correctly and saying no. Recorded as
  // `error`, a scanner probing three switched-off paths wrote 531 error lines
  // in one Qualys scan of test-idp, every one of them the row OUTCOMES says
  // nobody should be paged for.
  if (code === 501) {
    log.debug("Leaving outcomeOfStatus(). Not implemented here.");
    return 'refused';
  }
  if (code >= 500) {
    log.debug("Leaving outcomeOfStatus().");
    return 'error';
  }
  if (code >= 400) {
    log.debug("Leaving outcomeOfStatus().");
    return 'refused';
  }
  log.debug("Leaving outcomeOfStatus().");
  return 'success';
}

// Which of the three HTTP categories a path belongs to.
//
// The order matters and is not alphabetical: `/admin-api` starts with `/admin`,
// so testing for the console first would file every management API call as
// console access and the API category would be permanently empty.
function httpActionFor(path, method) {
  log.debug("Entering httpActionFor().");
  const write = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';
  if (path === '/admin-api' || path.indexOf('/admin-api/') === 0) {
    log.debug("Leaving httpActionFor().");
    return write ? 'api.change' : 'api.read';
  }
  if (path === '/admin' || path.indexOf('/admin/') === 0) {
    log.debug("Leaving httpActionFor().");
    return write ? 'admin.change' : 'admin.view';
  }
  log.debug("Leaving httpActionFor().");
  return 'protocol.call';
}

// A LIVENESS PROBE THAT SUCCEEDED IS NOT AN EVENT.
//
// `/healthcheck` is asked every few seconds for the whole life of the service —
// by the compose healthcheck, by the CI wait loop, by every launcher in the
// parent project — and it always answers the same 200. Recorded, it is by a
// wide margin the most common row in the log and it pushes everything a person
// came to this page to read off the end of a capped list: at the default cap an
// idle service can hold nothing else at all.
//
// A FAILED probe is still recorded, and that is the point of matching on the
// status rather than on the path alone. A healthcheck answering anything other
// than 200 is exactly the event somebody hunting a start-up failure wants to
// find, and it happens once rather than every five seconds.
//
// AND THE COUNTERS FOLLOW THE SAME RULE SINCE #312 (2026-10-13). They did
// not until then, on the argument that a counter is one row however often it
// goes up. That held for the table's length and not for what it SAYS: behind a
// load balancer the probes are the traffic — testidp's two HTTP target groups
// asked every node every ten seconds from every zone, 18,000 calls in a few
// hours and nearly all of them this one — and every other row on
// `/admin/metrics` read as noise beside it. `common/admin_stats.js` asks
// `quietWhenOk()` below, so the list is this one and there is no second copy;
// a quiet probe goes up a counter of its own there, `calls.healthProbes`,
// rather than vanishing.
const QUIET_WHEN_OK = ['/healthcheck'];

// A hot path (every answered request, twice): no Entering/Leaving pair.
/**
 * Whether an answered request is a liveness probe that succeeded: a `GET` or
 * `HEAD` of a path in `QUIET_WHEN_OK` answered 200. Neither the audit log nor
 * the metrics' request counts record one.
 *
 * @param method - the request method
 * @param path - the path, without its query string
 * @param status - the status answered
 */
function quietWhenOk(method, path, status) {
  const m = String(method || '').toUpperCase();
  return QUIET_WHEN_OK.indexOf(String(path || '')) >= 0 &&
      (m === 'GET' || m === 'HEAD') &&
      parseInt(status, 10) === 200;
}

function isQuietProbe(req, res, path) {
  log.debug("Entering isQuietProbe(). " + path);
  const quiet = quietWhenOk(req.method, path, res.statusCode);
  log.debug("Leaving isQuietProbe(). " + quiet);
  return quiet;
}

// Called once per answered request, from app.js's call log, beside
// stats.recordCall() — when the answer is handed to `res.end()` (or, for a
// response that bypassed it, on `finish`). `req` is still live at that point,
// which is what lets the actor be resolved here rather than being threaded
// through.
/**
 * Records one answered HTTP request; called by `app.js`'s call log.
 *
 * Every failed response gets an error code, and is recorded even with
 * `audit.protocolCalls` off. A healthcheck answered 200 is not recorded.
 *
 * @param req - the request
 * @param res - the response
 * @param detail - `route`, `matched` and `durationMs`
 * @returns the row written, or null when nothing was recorded
 */
function recordHttp(req, res, detail) {
  log.debug("Entering recordHttp(). " + req.method + " " +
            loggedPath(String(req.originalUrl || "")));
  const info = detail || {};
  // The URL WITHOUT its query string. The query is on the row as a detail where
  // it is interesting, and a path that carried it would make every distinct
  // ?page= a different-looking row for the same page view.
  const path = redactedPath(String(req.originalUrl || '/').split('?')[0]);
  if (isQuietProbe(req, res, path)) {
    log.debug("Leaving recordHttp(). A successful liveness probe; not " +
              "recorded.");
    return null;
  }
  const action = httpActionFor(path, req.method);
  // THE ERROR CODE: what the handler marked (common/error_codes.js), or the
  // generic code for a failed status nothing marked, so that every failed
  // response has one. A handler may mark a response whose STATUS is not a
  // failure — an OAuth error delivered to the client in a 302, an error page a
  // browser flow answers with 200 — and that row is then a refusal, which is
  // what it is.
  const marked = errorCodes.codeOf(res);
  const errorCode = marked ||
                    errorCodes.fallbackFor(res.statusCode, !!info.matched);
  // A SCHEDULER JOB CALLING THIS SERVICE. The poll of its own receiver
  // (`POST /ssf/poll`, `ssf.ts`) sets this. A 200 is the run row. A
  // refusal is still recorded.
  if (res.locals && res.locals.auditQuietWhenOk && !errorCode &&
      outcomeOfStatus(res.statusCode) === 'success') {
    log.debug("Leaving recordHttp(). A scheduler job's own call " +
              "succeeded; not recorded.");
    return null;
  }
  // A FAILURE IS RECORDED WITH THE FIREHOSE OFF. `audit.protocolCalls` exists
  // to silence the JWKS polls and metadata fetches; a refused request is the
  // row somebody turned the firehose off to be able to find.
  if (action === 'protocol.call' && !protocolCallsRecorded() && !errorCode) {
    log.debug("Leaving recordHttp(). audit.protocolCalls is off; not " +
              "recorded.");
    return null;
  }
  // THE MANAGEMENT API'S CALLER IS THE SUBJECT OF ITS TOKEN (#446,
  // 2026-10-05): `mgmt-api/admin_api.ts`'s gate leaves the subject it
  // verified on `res.locals.apiCaller`, and that is who made this call.
  // Only the token gates of the three APIs write it.
  // THE BROWSER SESSION IS A DIFFERENT FACT (#1332). A console call is
  // made by the token's subject and by the browser that holds the
  // sign-on cookie. The actor stays the token subject. The session id
  // is the cookie's stable sid, recorded even when `apiCaller` is set.
  const caller = res.locals && res.locals.apiCaller;
  const actor = (caller && String(caller.name || '')) || actorOfRequest(req);
  const actorSession = actorSessionOfRequest(req);
  const posted = (action === 'admin.change' || action === 'api.change')
    ? actionOf(req) : '';
  const statusOutcome = outcomeOfStatus(res.statusCode);
  const row = audit({
    // The incident ID an error page printed, if one did (#1326).
    seq: takeIncident(res) || undefined,
    action: action,
    outcome: (marked && statusOutcome === 'success') ? 'refused' :
              statusOutcome,
    errorCode: errorCode,
    actor: actor,
    // For `actorRealm`: `finish` may run outside the request's context.
    caller: caller || undefined,
    target: path,
    channel: 'http',
    // Named from the request rather than left to the ambient source: a
    // response that bypassed `res.end()` is recorded on `finish`, which may
    // run outside the request's asynchronous context.
    address: clientAddress.clientAddressOf(req),
    // The route PATTERN express matched, which is what admin_stats.js keys its
    // call table on — carried here too so that a row on this page and a row on
    // /admin/metrics can be lined up without guessing.
    protocol: '',
    summary: req.method + ' ' + path + ' → ' + res.statusCode +
             (posted ? ' (' + posted + ')' : '') +
             // AS AN OWNER (#607): the management API's gate let the call
             // through on the owner rule, so a delegated change reads as one.
             (caller && caller.owner ? ' as an owner' : ''),
    detail: Object.assign({
      method: req.method,
      status: res.statusCode,
      route: info.route || '',
      matched: !!info.matched,
      durationMs: info.durationMs || 0,
      query: queryText(req.query),
      postedAction: posted,
      via: caller && caller.owner ? 'owner' : ''
    }, actorSession ? { sessionId: actorSession } : {})
  });
  log.debug("Leaving recordHttp(). Recorded as " + action + ".");
  return row;
}

// The query string as one short line, for the detail column. Values are kept
// because on this service they are page numbers, filters and client ids rather
// than secrets — with the one exception below, which is not a rule that can be
// relaxed: an OAuth 2.0 authorization CODE and an id_token_hint travel in a
// query string, and both are credentials.
// AND A CAPABILITY IN A PATH (#571): `/authn-api` is keyed by the pending
// sign-in's id and a forced password change's step id, each a bearer
// capability over that sign-in, and the operation's path carries it. The row
// keeps the operation and drops the id. A second-factor or emailed-factor
// step's id since #572 and #573 (`/authn-api/mfa/{id}`) is another, the same
// capability `?mfa=` always was.
// THE WALLET SIGN-IN'S TRANSACTION (#574) is another: `/authn-api/wallet/
// {state}`. And the same capabilities travel in the QUERY of the pages they
// open — `/authn/login?authn=`, `/authn/wallet/wait?authn=&state=&mfa=`, a
// wallet's same-device return with its `response_code` — so a full URL a
// line records has those values replaced too (`REDACTED_CAPABILITIES`).
// THE PENDING CONSENT'S ID (#576) is one more: `/authn-api/consent/{id}`,
// the capability `/oauth2/consent?consent=` always carried.
// CASE-INSENSITIVE, as express matches a path.
const REDACTED_PATHS =
  /(\/authn-api\/(?:pending|password-change|wallet|mfa|consent)\/)[^/?#]+/gi;
// And a mailed sign-in link's token (#573, `/authn/email-link/open?t=`),
// which is a credential rather than a capability over a step.
const REDACTED_CAPABILITIES = ['authn', 'mfa', 'state', 'response_code',
                               'change', 't', 'consent'];
const REDACTED_QUERY_VALUES = new RegExp('([?&](?:' +
  REDACTED_CAPABILITIES.join('|') + ')=)[^&#]*', 'g');

/**
 * A request path with any capability it carries replaced by `(redacted)`.
 *
 * @param path - the path, without its query
 * @returns the path a row or a log line may carry
 */
function redactedPath(path) {
  log.debug("Entering redactedPath().");
  log.debug("Leaving redactedPath().");
  return String(path || '').replace(REDACTED_PATHS, '$1(redacted)')
    .replace(REDACTED_QUERY_VALUES, '$1(redacted)');
}

/**
 * The path of a request as any log line writes it (#3372): without its query,
 * and with every capability in it replaced. Never throws: a log line may be
 * the last thing a request does. A hot path (the barrier's line), so no
 * Entering/Leaving pair, which would drown the log.
 *
 * @param req - the request, node's or express's
 * @returns the path
 */
function requestPath(req) {
  return redactedPath(String((req && (req.originalUrl || req.url)) || '')
    .split('?')[0]);
}

/**
 * A parsed query with every capability's value replaced by `(redacted)`, for
 * the call log (#574).
 *
 * @param query - the query, name → value
 * @returns a copy a log line may carry
 */
function redactedQuery(query) {
  log.debug("Entering redactedQuery().");
  const out = {};
  Object.keys(query || {}).forEach(function (key) {
    out[key] = REDACTED_CAPABILITIES.indexOf(String(key).toLowerCase()) >= 0
      ? '(redacted)' : query[key];
  });
  log.debug("Leaving redactedQuery().");
  return out;
}

// The query names whose value is a credential or a bearer of one. Since
// #2403 the debug call log redacts them too, in product, so the rest
// (each a credential some URL in a protocol this service speaks may carry)
// were added beside the ten the audit row always redacted.
const REDACTED_QUERY_KEYS = ['code', 'id_token_hint', 'access_token', 'token',
                             'assertion', 'client_secret', 'password',
                             'credential', 'vp_token', 'response',
                             'id_token', 'refresh_token', 'client_assertion',
                             'samlresponse', 'samlart', 'wresult',
                             // YK-VAL's one-time password and signature,
                             // OpenID4VCI's codes, RFC 8693's tokens, RFC
                             // 8628's device code, PKCE's verifier and a
                             // back-channel Logout Token (#2403's review).
                             'otp', 'h', 'pre-authorized_code', 'tx_code',
                             'subject_token', 'actor_token', 'device_code',
                             'code_verifier', 'logout_token']
  .concat(REDACTED_CAPABILITIES);

const CREDENTIAL_URL_VALUES = new RegExp('([?&#](?:' +
  REDACTED_QUERY_KEYS.join('|') + ')=)[^&#]*', 'gi');

// ---------------------------------------------------------------------------
// WHAT THE DEBUG CALL LOG WRITES OF A URL (#2403, ASVS 5.0.0 16.2.5). The
// capabilities are always replaced (`redactedPath()`, `redactedQuery()`); in
// product (`mode.redactsRequestLog()`, the rule the headers and bodies of
// the same lines already follow) so is every value `REDACTED_QUERY_KEYS`
// names, in the query AND the fragment — an authorization code, a token, an
// assertion — because raising the level must not write a credential.
// Development keeps them: there the log is how an exchange is read.
// Required lazily: `mode.js` reaches this module through `helpers.js`.
// ---------------------------------------------------------------------------
function redactsCredentials() {
  log.debug("Entering redactsCredentials().");
  log.debug("Leaving redactsCredentials().");
  return require('./mode').redactsRequestLog();
}

/**
 * A URL or path as the debug call log may write it: its capabilities
 * replaced, and in product every credential in its query or fragment too.
 *
 * @param text - the URL, path or `Location` value
 * @returns the text a log line may carry
 */
function loggedPath(text) {
  log.debug("Entering loggedPath().");
  const capabilitiesOut = redactedPath(text);
  if (!redactsCredentials()) {
    log.debug("Leaving loggedPath(). Development.");
    return capabilitiesOut;
  }
  log.debug("Leaving loggedPath(). Credentials redacted.");
  return capabilitiesOut.replace(CREDENTIAL_URL_VALUES, '$1(redacted)');
}

/**
 * A parsed query as the debug call log may write it: `redactedQuery()`, and
 * in product every credential `REDACTED_QUERY_KEYS` names too.
 *
 * @param query - the query, name → value
 * @returns a copy a log line may carry
 */
function loggedQuery(query) {
  log.debug("Entering loggedQuery().");
  const out = redactedQuery(query);
  if (!redactsCredentials()) {
    log.debug("Leaving loggedQuery(). Development.");
    return out;
  }
  Object.keys(out).forEach(function (key) {
    if (REDACTED_QUERY_KEYS.indexOf(String(key).toLowerCase()) >= 0) {
      out[key] = '(redacted)';
    }
  });
  log.debug("Leaving loggedQuery(). Credentials redacted.");
  return out;
}

function queryText(query) {
  log.debug("Entering queryText().");
  const source = query || {};
  const parts = [];
  Object.keys(source).slice(0, MAX_DETAIL_KEYS).forEach(function (key) {
    const redact = REDACTED_QUERY_KEYS.indexOf(String(key).toLowerCase()) >= 0;
    parts.push(key + '=' + (redact ? '(redacted)'
                                   : trimmed(source[key], 60)));
  });
  log.debug("Leaving queryText().");
  return parts.join(' ');
}

// ---------------------------------------------------------------------------
// THE DIRECTORY FUNNEL.
//
// ldap_server.js calls recordDirectory() once per operation. The action is
// worked out HERE from the operation and the DN, so that the rule about what
// counts as a user — placement, because the directory is schemaless — is
// written once rather than at each of the six handlers.
//
// The containers are passed in rather than derived: this module knows nothing
// about the base DN and must not, since a realm's base is derived from its
// domain and the caller already has it resolved.
// ---------------------------------------------------------------------------
/**
 * Classifies a directory entry by where it sits.
 *
 * @param dn - the entry's DN
 * @param containers - the realm's `users` and `groups` container DNs
 * @returns `user`, `group` or `entry`
 */
function objectKindOf(dn, containers) {
  log.debug("Entering objectKindOf().");
  const lower = String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',');
  const users = String((containers && containers.users) || '').toLowerCase()
                  .replace(/\s*,\s*/g, ',');
  const groups = String((containers && containers.groups) || '').toLowerCase()
                   .replace(/\s*,\s*/g, ',');
  if (users && lower !== users &&
      lower.slice(-(users.length + 1)) === ',' + users) {
    log.debug("Leaving objectKindOf().");
    return 'user';
  }
  if (groups && lower !== groups &&
      lower.slice(-(groups.length + 1)) === ',' + groups) {
    log.debug("Leaving objectKindOf().");
    return 'group';
  }
  log.debug("Leaving objectKindOf().");
  return 'entry';
}

// operation is 'create' | 'delete' | 'update' | 'rename'. A search or a compare
// does not come through here — those have one action each, since "a search of a
// group" is not a thing anybody filters for.
/**
 * Returns the audit action for a directory operation on an entry, such as
 * `user.delete`.
 *
 * @param operation - `create`, `delete`, `update` or `rename`
 * @param dn - the entry's DN
 * @param containers - the realm's `users` and `groups` container DNs
 * @returns the action
 */
function directoryActionFor(operation, dn, containers) {
  log.debug("Entering directoryActionFor().");
  log.debug("Leaving directoryActionFor().");
  return objectKindOf(dn, containers) + '.' + operation;
}

/**
 * Records one directory operation; called once per LDAP operation by the
 * directory.
 *
 * @param event - the event, with the protocol defaulting to LDAP and the
 *   channel to `ldap`
 * @returns the row written, or null
 */
function recordDirectory(event) {
  log.debug("Entering recordDirectory().");
  const info = event || {};
  log.debug("Leaving recordDirectory().");
  return audit({
    action: info.action,
    outcome: info.outcome,
    actor: info.actor || '',
    actorForm: info.actorForm || '',
    target: info.target || '',
    protocol: info.protocol || 'LDAP',
    channel: info.channel || 'ldap',
    address: info.address || '',
    summary: info.summary || '',
    errorCode: info.errorCode || '',
    detail: info.detail
  });
}

// ---------------------------------------------------------------------------
// Reading it back.
//
// Newest first, which is what every list in this console does and what somebody
// debugging wants: the thing that just happened is the thing being debugged.
// A COPY of the array rather than the array itself, so that a caller iterating
// it while an endpoint records cannot have the ground move — the row objects
// themselves are shared and are never mutated after they are pushed.
// ---------------------------------------------------------------------------
/**
 * Lists every process's events, newest first.
 *
 * @returns a copy of the merged list
 */
function list() {
  log.debug("Entering list(). " + events.length + " event(s) held.");
  const out = merged().reverse();
  log.debug("Leaving list(). " + out.length + " event(s) returned, newest " +
                                              "first.");
  return out;
}

// THIS PROCESS'S RING, OLDEST FIRST (#641). Delivery reads this and not
// list(): list() is every process's events, newest first, and a second
// process delivering those would send each event twice. The array is the
// local ring, oldest at the front — the same copy merged() takes as `mine`.
// A copy, so a record during a tick cannot move the ground under the tick.
/**
 * Lists this process's own events, oldest first.
 *
 * The export job delivers these. `list()` is every process, newest first,
 * and is the wrong source for a cursor.
 *
 * @returns a copy of this process's ring
 */
function localEvents() {
  log.debug("Entering localEvents(). " + events.length + " event(s) held.");
  const out = events.slice(0);
  log.debug("Leaving localEvents(). " + out.length);
  return out;
}

// What an application's Authentication attempts tab counts as an attempt
// (#954). The acceptance and the refusal are the standard authentication
// event. A session refused after a credential was accepted is a different
// action and still an attempt at that application, so it is included.
// session.reauthenticate is the acceptance written a second time and is not.
// session.presented is an existing session honoured for an application with
// no credential asked for, which is the one way in that wrote no row these
// tabs read: it is an attempt that succeeded on the session alone.
const ATTEMPT_ACTIONS = {
  'authentication': true,
  'authentication.refused': true,
  'session.refuse': true,
  'session.refused': true,
  'session.presented': true
};

// A row names an application when detail.client_id or detail.application is
// one of the names the caller handed, trimmed and exact. Identifiers are not
// lower-cased (the registry's own rule). The summary and the target are not
// read: the target is a session id, and a sentence that happens to contain
// the name is not the application. Inlined in the filter below: it runs
// twice per row of the ring, and an Entering line there would be the log.
/**
 * Lists the authentication attempts that name one of `names`, newest first.
 *
 * The actions are `authentication`, `authentication.refused`,
 * `session.refuse`, `session.refused` and `session.presented`. A row
 * matches when
 * `detail.client_id` or `detail.application`, trimmed, is one of `names`
 * exactly. The list is this log: a capped ring, the same one `list()` reads.
 *
 * @param names - the application's identifier and its protocol names
 * @returns a copy of the matching rows, newest first
 */
function authenticationEventsFor(names) {
  log.debug("Entering authenticationEventsFor().");
  const wanted = {};
  (names || []).forEach(function (one) {
    const text = String(one == null ? '' : one).trim();
    if (text) {
      wanted[text] = true;
    }
  });
  if (!Object.keys(wanted).length) {
    log.debug("Leaving authenticationEventsFor(). No names.");
    return [];
  }
  const out = list().filter(function (row) {
    if (!ATTEMPT_ACTIONS[row.action]) {
      return false;
    }
    const detail = row.detail || {};
    const client = String(detail.client_id == null ? '' :
                          detail.client_id).trim();
    const application = String(detail.application == null ? '' :
                               detail.application).trim();
    return (client.length > 0 && wanted[client] === true) ||
           (application.length > 0 && wanted[application] === true);
  });
  log.debug("Leaving authenticationEventsFor(). " + out.length +
            " event(s).");
  return out;
}

// A row is one person's attempt when the actor, the form they presented,
// detail.sub or detail.presented is one of the names the caller handed,
// trimmed and exact. Names are not lower-cased. The summary and the target
// are not read: the target is a session id, and a sentence that happens to
// contain the name is not the person. Inlined
// in the filter: it runs once per row of the ring, and an Entering line
// there would be the log. `since` is a millisecond instant; a finite value
// above zero keeps rows at or after it. The console's user tab passes none,
// so it lists the whole capped ring.
/**
 * Lists the authentication attempts by one of `names`, newest first.
 *
 * The actions are the same five `authenticationEventsFor()` counts. A row
 * matches when `actor`, `actorForm`, `detail.sub` or `detail.presented`,
 * trimmed, is one of `names` exactly.
 *
 * @param names - the person's key, the forms they were seen under, and
 *   their subject
 * @param since - when given and above zero, only rows at or after this
 *   instant
 * @returns a copy of the matching rows, newest first
 */
function authenticationEventsForPerson(names, since) {
  log.debug("Entering authenticationEventsForPerson().");
  const wanted = {};
  (names || []).forEach(function (one) {
    const text = String(one == null ? '' : one).trim();
    if (text) {
      wanted[text] = true;
    }
  });
  if (!Object.keys(wanted).length) {
    log.debug("Leaving authenticationEventsForPerson(). No names.");
    return [];
  }
  const from = Number(since);
  const windowed = isFinite(from) && from > 0;
  const out = list().filter(function (row) {
    if (!ATTEMPT_ACTIONS[row.action]) {
      return false;
    }
    if (windowed && !(Number(row.at) >= from)) {
      return false;
    }
    const detail = row.detail || {};
    const actor = String(row.actor == null ? '' : row.actor).trim();
    const form = String(row.actorForm == null ? '' : row.actorForm).trim();
    const sub = String(detail.sub == null ? '' : detail.sub).trim();
    const presented = String(detail.presented == null ? '' :
                             detail.presented).trim();
    return (actor.length > 0 && wanted[actor] === true) ||
           (form.length > 0 && wanted[form] === true) ||
           (sub.length > 0 && wanted[sub] === true) ||
           (presented.length > 0 && wanted[presented] === true);
  });
  log.debug("Leaving authenticationEventsForPerson(). " + out.length +
            " event(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THIS PROCESS'S EVENTS, AND EVERY OTHER PROCESS'S, IN ONE LIST.
//
// The ring is declared `merge: 'own'`, which means each process writes only
// its OWN events to the store and never adopts another's into its memory. That
// is not a limitation to work around, it is the only correct arrangement: an
// audit log is a sequence of things that happened rather than a value, so a
// process that merged another's events into its own ring would then flush the
// combined list back as its own contribution — and every restart would
// multiply the log.
//
// So the merge happens HERE, on the way out, and it is the only place a reader
// ever sees more than this process's own events. Two consequences worth
// knowing:
//
//   * **`seq` IS UNIQUE ACROSS PROCESSES, AND RISES WITHIN EACH ONE (#465).**
//     Each process numbers from blocks it leased from the store
//     (`common/seq_allocator.ts`), so no two rows share a number — but two
//     processes hold different blocks, so the numbers are not one order
//     across them. The rows carry `origin`, and the sort below is by TIME,
//     because time is the only ordering two processes share; a reader
//     resumes by `at`, with `seq` as the row's name and the tie-break.
//   * **THE CAP IS PER PROCESS**, so a two-process deployment holds up to
//     twice `audit.maxEvents` between them. That is the honest behaviour
//     rather than a bug: each process bounds its own memory, and trimming
//     another process's contribution here would throw away rows that process
//     still holds and would report.
// ---------------------------------------------------------------------------
/**
 * Reads what the other processes changed in the audit log since it was last
 * asked (#820, `contributionsOnRead`), so `list()` and `summary()` answer
 * every process's events. Never rejects; with one process, or with nothing
 * noted, it resolves at once.
 *
 * @returns a promise, resolved when the rows are held
 */
function fresh() {
  log.debug("Entering fresh().");
  const counts = typeof replication.refreshContributions === 'function'
    ? replication.refreshContributions(['audit.nums']) : Promise.resolve();
  // THE TABLE, WHERE THERE IS ONE (#1616): this realm's newest rows, every
  // process's, read once per page. This process's own rows not yet written
  // are added by `merged()` from its ring.
  let store = null;
  try {
    store = require('../persistence/audit_store');
  } catch (e) {
    log.debug("Caught in fresh(): " + ((e && e.message) || e));
    store = null;
  }
  const cap = Math.max(1, parseInt(maxEvents(), 10) || 1);
  const read = store && store.active()
    ? store.newest(realms.currentId(), cap).then(function (rows) {
      stored.rows = rows;
    }, function (err) {
      log.warn(errorCodes.tag('STS-AUDIT-0020') + 'audit: sts_audit could ' +
               'not be read, so the page shows this process\'s own events: ' +
               ((err && err.message) || err));
      stored.rows = null;
    })
    : Promise.resolve().then(function () {
      // No table (or no longer one): nothing read earlier is shown.
      stored.rows = null;
    });
  log.debug("Leaving fresh().");
  return Promise.all([counts, read]).then(function () {
    return undefined;
  });
}

// ---------------------------------------------------------------------------
// A REALM'S ROWS ARE ITS OWN INSTANCE'S (#2403). The table keys a row by the
// realm's ID, and an ID can be removed and defined again; the purge removes
// only rows older than thirty days (`sts_audit_floor_age_ms()`), so a realm
// re-created within that time would read the rows of the one that went —
// rows its own administrators, confined to it (#32), have no business with
// ("deleted objects inherit nothing", rcbj 2026-11-10). So a read keeps only
// the rows recorded since THIS realm was defined. `createdAt` is the
// registry's own name for which realm of an ID this is (#137's remove
// carries it for the same question); the default realm has none and is
// never removed, so it keeps everything. Reading rather than writing an
// instance into each row keeps the row, its chain checksums and the API's
// closed model as they are, and covers the rows already stored.
// ---------------------------------------------------------------------------
//
// The instant is read once per read (`instanceSince()`) and the per-row test
// is inlined in each filter: it runs once per row of the ring and of the
// table's answer, and an Entering line there would be the log.
//
// TWO CLOCKS: `createdAt` is the defining node's clock and a row's `at` the
// recording node's, so where nodes' clocks disagree, rows recorded within
// that skew of the moment the realm was defined may be shown or hidden.
/**
 * The instant the ambient realm's present instance was defined, or 0 when
 * every row is its own (the default realm, or a realm with no `createdAt`).
 *
 * @returns milliseconds since the epoch, or 0
 */
function instanceSince() {
  log.debug("Entering instanceSince().");
  const realm = realms.current() || {};
  const since = Number(realm.createdAt);
  log.debug("Leaving instanceSince().");
  return realm.builtin || !(since > 0) ? 0 : since;
}

function merged() {
  log.debug("Entering merged().");
  const since = instanceSince();
  const mine = events.slice(0).filter(function (row) {
    return !since || Number((row || {}).at) >= since;
  });
  const cap = Math.max(1, parseInt(maxEvents(), 10) || 1);
  // THE TABLE'S ROWS (#1616), as `fresh()` last read them, with this
  // process's own events beside them — those not yet written, and those
  // written since — each event once, by its origin and seq.
  const fromStore = Array.isArray(stored.rows)
    ? stored.rows.filter(function (row) {
      return !since || Number((row || {}).at) >= since;
    }) : null;
  if (!fromStore || !fromStore.length) {
    log.debug("Leaving merged().");
    // ONE PROCESS AND NO TABLE — memory, an LDIF store, development — or a
    // table not read yet: this process's ring, as it always was.
    return mine;
  }
  const seen = new Set();
  let all = [];
  fromStore.concat(mine).forEach(function (row) {
    const id = String(row.origin || '') + ':' + String(row.seq);
    if (!seen.has(id)) {
      seen.add(id);
      all.push(row);
    }
  });
  // BY TIME, and stably by origin and sequence within one millisecond so that
  // two events a process recorded in one tick keep the order it recorded them
  // in. Without the tie-break the sort is unstable across engines and a page
  // refresh could reorder two rows for no reason a reader could see.
  all.sort(function (a, b) {
    if ((a.at || 0) !== (b.at || 0)) {
      return (a.at || 0) - (b.at || 0);
    }
    if ((a.origin || '') !== (b.origin || '')) {
      return String(a.origin || '') < String(b.origin || '') ? -1 : 1;
    }
    return (a.seq || 0) - (b.seq || 0);
  });
  // THE REALM'S NEWEST `audit.maxEvents` (#1616): retention is per realm
  // now, and the table keeps at least 1000 between its runs.
  if (all.length > cap) {
    all = all.slice(all.length - cap);
  }
  log.debug("Leaving merged().");
  return all;
}

// ---------------------------------------------------------------------------
// AT A START, WITH THE STORE OPEN (#1616): this process's own newest events
// back into its ring — what the segments restored until then, and what
// `audit_export.ts`'s cursor walks (`localEvents()`) — and, in the front
// process, the old segments copied into `sts_audit` once. Never rejects: a
// failure is said (STS-AUDIT-0021) and the service starts.
// ---------------------------------------------------------------------------
/**
 * Puts this process's own newest stored events back into its ring, and in
 * the front process copies the old segments into `sts_audit` (#1616).
 *
 * @param opts - `{ migrate }`: copy the old segments (the front process)
 * @returns a promise of `{ restored, copied }`
 */
function restoreFromStore(opts) {
  log.debug("Entering restoreFromStore().");
  let store = null;
  try {
    store = require('../persistence/audit_store');
  } catch (e) {
    log.debug("Caught in restoreFromStore(): " + ((e && e.message) || e));
    store = null;
  }
  if (!store || !store.active()) {
    log.debug("Leaving restoreFromStore(). No table.");
    return Promise.resolve({ restored: 0, copied: 0 });
  }
  const out = { restored: 0, copied: 0 };
  const origin = processOrigin();
  const cap = Math.max(1, parseInt(maxEvents(), 10) || 1);
  const copy = opts && opts.migrate ? migrateLegacy(store) : Promise.resolve(0);
  log.debug("Leaving restoreFromStore().");
  return copy.then(function (copied) {
    out.copied = copied;
    return Promise.all(realms.list().map(function (realm) {
      return realms.run(realm, function () {
        return store.newest(realm.id, cap, origin).then(function (rows) {
          const have = new Set(events.map(function (row) {
            return String(row.seq);
          }));
          const since = instanceSince();
          const back = (rows || []).slice().reverse().filter(function (row) {
            return !have.has(String(row.seq)) &&
              (!since || Number((row || {}).at) >= since);
          });
          if (back.length) {
            const now = events.splice(0, events.length);
            back.concat(now).forEach(function (row) {
              events.push(row);
            });
            trimToCap();
            out.restored += back.length;
          }
        });
      });
    }));
  }).then(function () {
    return out;
  }, function (err) {
    log.warn(errorCodes.tag('STS-AUDIT-0021') + 'audit: the stored events ' +
             'could not be read back at the start: ' +
             ((err && err.message) || err));
    return out;
  });
}

// THE COPY OF THE OLD RING (#1616): every realm's segments — this process's,
// restored into `legacyEvents`, and every other process's, through the
// fan-in — written into `sts_audit` with their chain checksums, and only
// when every realm's copy has been written, the segments removed. Running
// it again — every start of the front process does — finds nothing, or a
// straggler's segments (a node still on 1.1 during a rolling upgrade), and
// copies those: an INSERT meeting its own row does nothing.
function migrateLegacy(store) {
  log.debug("Entering migrateLegacy().");
  const refresh = typeof replication.refreshContributions === 'function'
    ? replication.refreshContributions(['audit.events']) : Promise.resolve();
  log.debug("Leaving migrateLegacy().");
  return refresh.then(function () {
    let total = 0;
    return Promise.all(realms.list().map(function (realm) {
      return realms.run(realm, function () {
        const rows = legacyEvents.slice(0);
        replication.remoteSegmentedRows('audit.events', realm.id)
          .forEach(function (theirs) {
            if (Array.isArray(theirs)) {
              Array.prototype.push.apply(rows, theirs);
            }
          });
        total += rows.length;
        return rows.length ? store.insertRows(realm.id, rows) : 0;
      });
    })).then(function () {
      if (!total) {
        return 0;
      }
      return store.dropLegacy().then(function (gone) {
        realms.list().forEach(function (realm) {
          realms.run(realm, function () {
            legacyEvents.splice(0, legacyEvents.length);
          });
        });
        log.info('audit: ' + total + ' event(s) of the old ring were copied ' +
                 'into sts_audit, the append-only table, and its ' + gone +
                 ' segment row(s) removed (#1616).');
        return total;
      });
    });
  });
}

// The counts the page's tiles and the API's summary need, taken in one pass
// rather than by filtering the list six times.
/**
 * Counts the events of every process by category, action and outcome, with what
 * is held, recorded and dropped.
 *
 * @returns the counts, the cap and the oldest and newest times and sequences
 */
function summary() {
  log.debug("Entering summary().");
  const byCategory = {};
  const byAction = {};
  const byOutcome = {};
  CATEGORIES.forEach(function (entry) { byCategory[entry.category] = 0; });
  OUTCOMES.forEach(function (name) { byOutcome[name] = 0; });
  // EVERY PROCESS'S EVENTS, like list() — a summary that counted only this
  // process's while the page below it listed everybody's would be two numbers
  // for one thing, which is the shape of disagreement this repository spends
  // most of its design on avoiding.
  const all = merged();
  // THE OTHER PROCESSES' TALLIES TOO. `recorded` is "everything ever
  // recorded", which is what says whether the cap has bitten, and it is a
  // counter rather than a length — so it comes from the counter store's own
  // fan-in rather than from the list.
  let recorded = nums.recorded;
  replication.remoteRows('audit.nums', undefined, '')
             .forEach(function (theirs) {
    recorded += Number((theirs || {}).recorded || 0);
  });
  all.forEach(function (row) {
    byCategory[row.category] = (byCategory[row.category] || 0) + 1;
    byAction[row.action] = (byAction[row.action] || 0) + 1;
    byOutcome[row.outcome] = (byOutcome[row.outcome] || 0) + 1;
  });
  const out = {
    held: all.length,
    // Everything ever recorded, which is the number that says whether the cap
    // has bitten. `held` alone would read as "this is all there was".
    recorded: recorded,
    // WHAT THIS PROCESS ITSELF HOLDS, beside the total. With one process the
    // two are equal and the second is noise; with several, the difference is
    // the whole of what coordination is doing, and an operator looking at a
    // number that does not match `wc -l` on one container's log needs to be
    // able to see why.
    heldHere: events.length,
    processes: 1 +
      replication.remoteSegmentedRows('audit.events').length,
    dropped: dropped,
    droppedEarly: early.dropped,
    retentionDays: Number(config.value('audit.retentionDays')),
    maxEvents: maxEvents(),
    protocolCalls: protocolCallsRecorded(),
    oldestAt: all.length ? all[0].at : 0,
    newestAt: all.length ? all[all.length - 1].at : 0,
    oldestSeq: all.length ? all[0].seq : 0,
    newestSeq: all.length ? all[all.length - 1].seq : 0,
    byCategory: byCategory,
    byAction: byAction,
    byOutcome: byOutcome
  };
  log.debug("Leaving summary(). " + out.held + " held, " + out.dropped + " " +
      "dropped.");
  return out;
}

log.info('The audit log is running: every authentication, session, directory ' +
         'operation, console interaction, management API call and protocol ' +
         'endpoint call is recorded as an event. It is at /admin/audit and ' +
         'GET /admin-api/audit, holds at most ' + maxEvents() + ' events in ' +
         'memory, and carries no credential of any kind.');

// ---------------------------------------------------------------------------
// THE AUDIT NAMESPACE OF THE SERVER'S PROSE (#543 phase 2b): the vocabulary's
// labels and sentences, which `GET /admin-api/audit` carries as `categories`
// and `actions`. The EVENTS are not harvested: a row's summary and detail
// are records, written when something happened, and an id (`category`,
// `action`, `outcome`) is a value the filters send back. A row is keyed by
// its own id here rather than by `harvest()`'s choice of one, because an
// action carries a `category` too, and that is the id `harvest()` would
// reach first.
// ---------------------------------------------------------------------------
/**
 * The `/admin-api` routes whose answers carry this file's prose (#543).
 */
const PROSE_ROUTES = ['/admin-api/audit'];

/**
 * Extracts the audit namespace (#543 phase 2b): each category's label and
 * sentence and each action's label.
 *
 * `server_prose` is required here, LAZILY, which is safe however early this
 * file is loaded: `server_prose` requires `helpers.js`, which this file
 * requires too, and only this function needs it.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  const harvest = require('./server_prose').harvest;
  const categories = {};
  CATEGORIES.forEach(function (one) {
    categories[one.category] = { label: one.label, what: one.what };
  });
  const actions = {};
  ACTIONS.forEach(function (one) {
    actions[one.action] = { label: one.label };
  });
  const out = Object.assign(
    harvest('audit.categories', categories, ['label', 'what']),
    harvest('audit.actions', actions, ['label']));
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * The audit log: what happened here, in the order it happened, as discrete
 * events.
 *
 * A library with no routes. No credential is ever recorded, and recording never
 * fails an operation.
 *
 * @namespace
 */
module.exports = {
  verifyIntegrity: verifyIntegrity,
  restoreFromStore: restoreFromStore,
  CATEGORIES: CATEGORIES,
  redactedPath: redactedPath,
  requestPath: requestPath,
  redactedQuery: redactedQuery,
  loggedPath: loggedPath,
  loggedQuery: loggedQuery,
  REDACTED_QUERY_KEYS: REDACTED_QUERY_KEYS,
  ACTIONS: ACTIONS,
  OUTCOMES: OUTCOMES,
  audit: audit,
  record: audit,
  recordHttp: recordHttp,
  reserveIncident: reserveIncident,
  quietWhenOk: quietWhenOk,
  recordDirectory: recordDirectory,
  failure: failure,
  directoryActionFor: directoryActionFor,
  objectKindOf: objectKindOf,
  setActorResolver: setActorResolver,
  setActorSessionResolver: setActorSessionResolver,
  withSource: withSource,
  currentAddress: ambientAddress,
  currentRequest: ambientRequest,
  sessionIdOf: sessionIdOf,
  currentActor: ambientActor,
  list: list,
  localEvents: localEvents,
  instanceSince: instanceSince,
  authenticationEventsFor: authenticationEventsFor,
  authenticationEventsForPerson: authenticationEventsForPerson,
  summary: summary,
  fresh: fresh,
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose
};
