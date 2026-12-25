// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: acme.ts
//
// ---------------------------------------------------------------------------
// THE ACME SERVER (RFC 8555), PER TRUST REALM, AT /enroll/acme (2026-09-13).
//
// An ACME client proves who it is with a key, asks for certificates for
// identifiers, proves control of each identifier, and is handed a certificate
// from this realm's ACME Issuing CA. Three things about THIS server make it
// different from a public CA, and each is a decision rcbj made rather than a
// gap:
//
//   * **AN ACCOUNT IS BOUND TO A DIRECTORY ENTRY FOR LIFE.** `newAccount`
//     REQUIRES an External Account Binding (section 7.3.4) — a MAC key that was
//     issued for ONE person or application, by that person on the portal or by
//     an administrator on the console or `/admin-api`. The account records the
//     entry, and every certificate it is ever issued names that entry and is
//     kept on it. The ADMIN path in ACME is therefore an EAB key an operator
//     created for somebody else's entry; nothing in the protocol lets an
//     account speak for a second entry.
//   * **NO CHALLENGE EVER DIALS OUT.** Section 8's challenges prove control of
//     a name by making the CA fetch something the client put there. This
//     service does not dial an address somebody supplied (the root CLAUDE.md's
//     non-goal row), so an identifier is authorized by the ENTRY instead: a
//     host name an administrator REGISTERED on the entry, the person's own
//     `mail`, the entry's own identifier. Those authorizations are created
//     `valid` and carry one challenge of the type `sts-entry-binding-01`,
//     already `valid`, so a conforming client sees nothing to do; an
//     identifier the entry does not own fails `newOrder` with
//     `rejectedIdentifier` rather than leaving a pending authorization that can
//     never complete.
//   * **EVERYTHING ABOUT THE CERTIFICATE IS `common/cert_enrollment.ts`'s.**
//     This module decides the wire format and nothing else: who may be issued
//     what, what the certificate says, where it is kept and how it is revoked
//     are the enrollment core's, shared with EST and SCEP.
//
// The envelope (JWS, nonces, EAB, schemas) is `acme_jws.ts`; the state is
// `acme_store.ts`; the console and `/admin-api` read `acme_console.ts`, which
// `acme_admin.ts` draws. `acme/CLAUDE.md` carries the RFC sections, the
// documented exceptions and the traps.
//
// **REQUIRED AT 23e** (`common/protocol_stack.ts`), after the console at 18
// whose shell `acme_admin.ts` draws with, and after `ldap` at 21 whose slot the
// enrollment core reads entries through. It requires `./acme_admin` itself so
// the family is one REQUIRE there; the routes are two `register()` calls on
// the next lines, this module's and then `acme_admin`'s (#50, R1).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `Acme` takes the modules it uses through its constructor
// (`AcmeDeps`). Since #50's R2 the composition root builds the instance
// (`Acme.defaultDeps()`) and installs it; the module's old export names are
// FACADES that forward to it, for the JavaScript callers, and a process without
// the root builds a default when the module finishes loading. `Acme` is
// exported beside them for the composition root.
//
// **THE ROUTES ARE REGISTERED BY `registerRoutes()`**, which the module
// exports and `common/protocol_stack.ts` calls (#50, R1) at the point in the
// route order where requiring this module used to register them, so rule 1's
// order is unchanged. Requiring the module registers nothing.
// ---------------------------------------------------------------------------

import app = require('../common/app');
import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
const { log } = helpers;
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import audit = require('../common/audit');
import realms = require('../common/realms');
import core = require('../common/cert_enrollment');
import monitor = require('../common/enrollment_monitor');
import validation = require('../common/validation');
import jws = require('./acme_jws');
import store = require('./acme_store');
// The atomic "once" a finalize is held to across nodes. A LIBRARY that reaches
// `persistence.js` lazily; see the finalize handler.
import claims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');
import holderLock = require('../common/holder_lock');
import InstanceSlot = require('../common/instance_slot');
// WHICH CELL ANSWERS (#98 D10): the cell map, the placement helpers and the
// channel the fan-out lookup below goes over. Libraries; each is a no-op in a
// single-cell service.
import cells = require('../common/cells');
import cellPlacement = require('../common/cell_placement');
import cellChannel = require('../common/cell_channel');
// THE REGISTERS, THE RESOURCES AND THE ANSWERS ARE THE MODEL'S (#1579):
// `models/enrollment/acme.tsp`. A leaf.
import EnrollmentModel = require('../common/enrollment_model');

/**
 * The enrollment family's name: `acme`.
 */
const FAMILY = 'acme';
/**
 * Where the ACME server answers: `/enroll/acme`.
 */
const PREFIX = '/enroll/acme';

// The one challenge type an authorization here carries, the model's
// `challenge-types` register (#1579). Its name says what it is: the
// identifier was bound to the entry by the directory, not proven by a fetch.
// See the header.
/**
 * The one challenge type an authorization here carries, already valid: the
 * identifier was bound to the entry by the directory, not proven by a fetch.
 */
const CHALLENGE_TYPE = EnrollmentModel.names('acme', 'challenge-types')[0];

// The identifier types a newOrder may name, the model's `identifier-types`
// register (#1579): RFC 8555's `dns`, RFC 8738's `ip`, RFC 8823's `email`,
// and draft-ietf-acme-device-attest's `permanent-identifier`, which here
// names the entry itself.
/**
 * The identifier types a newOrder may name: `dns`, `ip`, `email` and
 * `permanent-identifier`.
 */
const IDENTIFIER_TYPES = EnrollmentModel.names('acme', 'identifier-types');

// The error types a refusal of does not count against the caller's throttle:
// the model's `problems` rows marked `counted: false` (#1579) — a stale nonce,
// the ordinary course of a conforming client, and the throttle itself.
const UNCOUNTED_PROBLEMS = EnrollmentModel.rows('acme', 'problems')
  .filter(function (row) {
    return row.counted === false;
  }).map(function (row) {
    return row.name;
  });

// What each issued profile is, for the directory's `meta.profiles`
// (draft-ietf-acme-profiles section 3) and the console's profile table.
/**
 * What each issued certificate profile is, for the directory's `meta.profiles`
 * and the console.
 */
const PROFILE_DESCRIPTIONS = {
  'tls-server': 'A TLS server certificate (serverAuth) for host names ' +
                'registered on the account\'s entry.',
  'tls-client': 'A TLS client certificate (clientAuth) naming the entry.',
  'tls-server-client': 'serverAuth and clientAuth, for host names ' +
                       'registered on the entry.',
  'digital-signature': 'A signing certificate (digitalSignature, ' +
                       'nonRepudiation) naming the entry.',
  'key-encipherment': 'A key-encipherment certificate naming the entry.',
  'code-signing': 'A code-signing certificate (codeSigning) naming the entry.',
  'email': 'An S/MIME certificate (emailProtection) for the person\'s own ' +
           'mail address.',
  'timestamping': 'A time-stamping authority certificate (timeStamping).',
  'smartcard-logon': 'A smartcard logon certificate carrying the person\'s ' +
                     'user principal name (userPrincipalName, else mail).',
  // THE PIV SLOT PROFILES (#1955 P2).
  'piv-auth': 'A PIV Authentication certificate for YubiKey slot 9a ' +
              '(clientAuth, id-pkinit-KPClientAuth, smart-card logon) ' +
              'naming the person\'s Kerberos principal.',
  'piv-sign': 'A PIV Digital Signature certificate for slot 9c ' +
              '(digitalSignature, nonRepudiation, emailProtection).',
  'piv-key-management': 'A PIV Key Management certificate for slot 9d ' +
                        '(keyEncipherment, emailProtection) for the ' +
                        'person\'s mail address.',
  'piv-card-auth': 'A PIV Card Authentication certificate for slot 9e, ' +
                   'which works without a PIN and does not sign in by ' +
                   'default.'
};

import AcmeProperties = require('./properties');

// The lock of the key an account opens with or changes to
// (`common/holder_lock.js`).
const NEW_KEY_LOCK = holderLock.create(undefined, {
  scope: 'acme.new-key',
  ttlMs: AcmeProperties.NEW_KEY_LOCK_MS,
  safetyMs: AcmeProperties.NEW_KEY_LOCK_SAFETY_MS,
  waitMs: AcmeProperties.NEW_KEY_WAIT_MS,
  mustCatchUp: true,
  status: HttpStatus.CONFLICT,
  codes: { busy: 'STS-ACME-0073', store: 'STS-ACME-0099',
           commit: 'STS-ACME-0099' },
  says: {
    busy: function (): string {
      log.debug("Entering NEW_KEY_LOCK.says.busy().");
      log.debug("Leaving NEW_KEY_LOCK.says.busy().");
      return 'The key is being given to another account.';
    },
    store: function (): string {
      log.debug("Entering NEW_KEY_LOCK.says.store().");
      log.debug("Leaving NEW_KEY_LOCK.says.store().");
      return 'The server could not check the key just now. Retry.';
    }
  }
});
// Rows per page of an account's orders list (section 7.1.2.1).
const ORDERS_PER_PAGE = AcmeProperties.ORDERS_PER_PAGE;

// A path segment this service minted: base64url, bounded. Anything else in an
// `:id` is a 404 before a store is looked at.
const ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

// The orders list's query, the model's `orders-query` (#1579).
const ORDERS_QUERY = EnrollmentModel.body('acme', 'orders-query');

// What `Acme` needs from the rest of the service: the modules this file
// used to reach for itself, passed in so that the composition root can build
// one and a test can build one with stubs.
interface AcmeDeps {
  helpers: typeof helpers;
  log: typeof log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  stsCrypto: typeof stsCrypto;
  audit: typeof audit;
  realms: typeof realms;
  core: typeof core;
  monitor: typeof monitor;
  validation: typeof validation;
  jws: typeof jws;
  store: typeof store;
  claims: typeof claims;
  writeScope: typeof writeScope;
  cells: typeof cells;
  cellPlacement: typeof cellPlacement;
  cellChannel: typeof cellChannel;
}

type RouteApp = typeof app;

/**
 * The ACME server (RFC 8555), per trust realm, at `/enroll/acme`.
 *
 * An account is bound for life to a directory entry by a required External
 * Account Binding; no challenge dials out, since identifiers are authorized by
 * the entry; and everything about the certificate is
 * `common/cert_enrollment.ts`'s.
 */
class Acme {
  /**
   * Creates the ACME server.
   *
   * @param deps - the modules it uses: the enrollment core, the envelope
   * reader, the store, the claims and the rest
   */
  constructor(private readonly deps: AcmeDeps) {
    deps.log.debug("Entering Acme.constructor().");
    deps.log.debug("Leaving Acme.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the dependencies
   */
  static defaultDeps(): AcmeDeps {
    log.debug("Entering Acme.defaultDeps().");
    log.debug("Leaving Acme.defaultDeps().");
    return {
      helpers: helpers,
      log: log,
      config: config,
      errorCodes: errorCodes,
      stsCrypto: stsCrypto,
      audit: audit,
      realms: realms,
      core: core,
      monitor: monitor,
      validation: validation,
      jws: jws,
      store: store,
      claims: claims,
      writeScope: writeScope,
      cells: cells,
      cellPlacement: cellPlacement,
      cellChannel: cellChannel
    };
  }

  // ---------------------------------------------------------------------------
  // URLS. Every one absolute, from `baseUrlOf(req)`, so it carries the realm.
  // ---------------------------------------------------------------------------
  /**
   * Builds every ACME URL for a request, absolute and carrying the realm.
   *
   * @param req - the request
   * @returns the fixed URLs, and functions building each resource's URL from
   * its id
   */
  urlsFor(req) {
    const { log, helpers } = this.deps;
    log.debug("Entering Acme.urlsFor().");
    const base = helpers.baseUrlOf(req) + PREFIX;
    log.debug("Leaving Acme.urlsFor().");
    return {
      base: base,
      directory: base + '/directory',
      newNonce: base + '/new-nonce',
      newAccount: base + '/new-account',
      newOrder: base + '/new-order',
      revokeCert: base + '/revoke-cert',
      keyChange: base + '/key-change',
      renewalInfo: base + '/renewal-info',
      account: function (id) { return base + '/account/' + id; },
      orders: function (id) { return base + '/account/' + id + '/orders'; },
      order: function (id) { return base + '/order/' + id; },
      finalize: function (id) { return base + '/order/' + id + '/finalize'; },
      authz: function (id) { return base + '/authz/' + id; },
      challenge: function (id) { return base + '/challenge/' + id; },
      cert: function (id) { return base + '/cert/' + id; }
    };
  }

  // ---------------------------------------------------------------------------
  // RESPONSES. Every ACME response carries a fresh Replay-Nonce, the `index`
  // link to the directory and `Cache-Control: no-store` — the nonce is a
  // single-use credential and section 7.2 says a response carrying one must not
  // be cached.
  // ---------------------------------------------------------------------------
  /**
   * Sets the headers every ACME response carries: a fresh Replay-Nonce, the
   * `index` link and `Cache-Control: no-store`.
   *
   * @param ctx - the request context
   */
  commonHeaders(ctx) {
    const { log, config, jws, realms } = this.deps;
    log.debug("Entering Acme.commonHeaders().");
    const lifetime = Number(config.value('acme.nonceLifetimeS'));
    ctx.res.set('Replay-Nonce', jws.mintNonce(realms.currentId(), lifetime));
    ctx.res.set('Cache-Control', 'no-store');
    ctx.res.append('Link', '<' + ctx.urls.directory + '>;rel="index"');
    log.debug("Leaving Acme.commonHeaders().");
  }

  /**
   * Sends an ACME JSON response with the common headers.
   *
   * @param ctx - the request context
   * @param status - the HTTP status
   * @param body - the resource
   * @param location - the `Location` header, where there is one
   */
  sendJson(ctx, status, body, location?) {
    const { log } = this.deps;
    log.debug("Entering Acme.sendJson(). status=" + status);
    this.commonHeaders(ctx);
    if (location) {
      ctx.res.set('Location', location);
    }
    ctx.res.status(status).type('application/json')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving Acme.sendJson().");
  }

  /**
   * Holds an answer to its model and hands it back unchanged: what the
   * model does not allow is recorded under STS-ACME-0100, and the answer is
   * sent as it was built, because the model describes the wire and does not
   * reshape it (#1579).
   *
   * @param id - the answer's id in `models/enrollment/acme.tsp`
   * @param value - the answer
   * @returns the answer
   */
  held(id, value) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Acme.held(). id=" + id);
    const problems = EnrollmentModel.undeclared(FAMILY, id, value);
    if (problems.length > 0) {
      log.error(errorCodes.tag('STS-ACME-0100') + 'the ACME ' + id +
                ' answer is not its model\'s: ' + problems.join('; '));
    }
    log.debug("Leaving Acme.held().");
    return value;
  }

  /**
   * Holds a problem document to its model and its type to the model's
   * error types, recording what does not fit under STS-ACME-0100 or
   * STS-ACME-0101; the document is sent as built (#1579).
   *
   * @param type - the error type, without its prefix
   * @param body - the problem document
   */
  holdProblem(type, body) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Acme.holdProblem(). type=" + type);
    const prefix = this.deps.jws.ERROR_PREFIX;
    const types = [type].concat((body.subproblems || []).map(function (one) {
      return String(one.type).replace(prefix, '');
    }));
    types.forEach(function (one) {
      if (EnrollmentModel.unknownTerm(FAMILY, 'problems', one)) {
        log.error(errorCodes.tag('STS-ACME-0101') + 'the ACME error type "' +
                  one + '" is not one models/enrollment/acme.tsp declares.');
      }
    });
    this.held('problem', body);
    log.debug("Leaving Acme.holdProblem().");
  }

  /**
   * Records one request on the enrollment monitor.
   *
   * @param ctx - the request context
   * @param detail - what happened
   */
  record(ctx, detail) {
    const { log, monitor } = this.deps;
    log.debug("Entering Acme.record().");
    monitor.record(FAMILY, Object.assign({ operation: ctx.operation,
                                           principal: ctx.principal || null,
                                           target: ctx.target || null },
                                         detail || {}));
    log.debug("Leaving Acme.record().");
  }

  // ---------------------------------------------------------------------------
  // AN ACCOUNT IS BOUND TO AN ENTRY, NOT TO A NAME (2026-11-16, rcbj's rule on
  // #1612: a person or application deleted and made again under the same
  // name inherits nothing). An account records the entry its External
  // Account Binding key named by KIND AND NAME, and every order resolved that
  // name — so the deleted holder's ACME client, still holding its account
  // key, ordered certificates for whoever was made again under the name, and
  // could revoke theirs. Since this date the account also records the
  // entry's `entryUUID` (`entryUuid`), and an entry under the name with
  // another one is not the account's: refused as the entry being gone
  // (STS-ACME-0048), which for this account it is. An account made before
  // carries none and is answered by the name, as it always was.
  // ---------------------------------------------------------------------------
  sameHolder(account, resolved) {
    const { log } = this.deps;
    log.debug("Entering Acme.sameHolder().");
    const bound = String((account && account.entryUuid) || '');
    const now = String((resolved && resolved.ok && resolved.uuid) || '');
    const same = !!(resolved && resolved.ok) &&
      (!bound || !now || bound === now);
    log.debug("Leaving Acme.sameHolder(). " + same);
    return same;
  }

  // ---------------------------------------------------------------------------
  // THE ONE ERROR RESPONSE (RFC 7807 problem document, section 6.7). The code
  // is marked on the response and never written into it; a refusal is counted
  // against the caller for the throttle except where the refusal is the
  // ordinary course of a conforming client (a stale nonce) or is the throttle
  // itself.
  // ---------------------------------------------------------------------------
  /**
   * Sends an RFC 7807 problem document (section 6.7), the one error response,
   * with the error code marked and never written into it.
   *
   * A refusal counts against the caller's throttle unless it is `badNonce`,
   * `rateLimited` or a 405; where the throttle is shared, a count that crosses
   * the limit is answered `rateLimited` instead.
   *
   * @param ctx - the request context
   * @param status - the HTTP status
   * @param type - the ACME error type, without its prefix
   * @param code - the error code
   * @param detail - the problem's detail
   * @param extra - further members, such as `subproblems`
   * @returns null
   */
  // error-code: none — the definition of the helper; every call names its code
  acmeProblem(ctx, status, type, code, detail, extra?) {
    const { log, jws, core } = this.deps;
    const self = this;
    log.debug("Entering Acme.acmeProblem(). type=" + type + " code=" + code);
    const body = Object.assign({ type: jws.ERROR_PREFIX + type,
                                 detail: String(detail).slice(0, 2000),
                                 status: status }, extra || {});
    if (body.subproblems) {
      body.subproblems = body.subproblems.map(function (one) {
        return Object.assign({}, one, { type: jws.ERROR_PREFIX + one.type });
      });
    }
    const counts = UNCOUNTED_PROBLEMS.indexOf(type) < 0 &&
      status !== HttpStatus.METHOD_NOT_ALLOWED;
    if (counts && core.sharesThrottle()) {
      // WHERE THE THROTTLE IS SHARED THE COUNT DECIDES THE ANSWER (2026-09-14):
      // a refusal whose count took the caller past the limit is answered
      // `rateLimited` (RFC 8555 section 6.6) — `core.countFailureShared()`.
      core.countFailureShared(FAMILY, ctx.req, ctx.identity || '')
        .then(function (overLimit) {
          if (!overLimit) {
            self.sendProblem(ctx, status, code, body);
            return;
          }
          ctx.res.set('Retry-After', String(core.retryAfterOf(overLimit)));
          self.sendProblem(ctx, 429, 'STS-ENROLL-0061',
                           { type: jws.ERROR_PREFIX + 'rateLimited',
                             detail: overLimit.why, status:
                               HttpStatus.TOO_MANY_REQUESTS });
        });
      log.debug("Leaving Acme.acmeProblem(). Counting first.");
      return null;
    }
    if (counts) {
      core.countFailure(FAMILY, ctx.req, ctx.identity || '');
    }
    this.sendProblem(ctx, status, code, body);
    log.debug("Leaving Acme.acmeProblem().");
    return null;
  }

  // The bytes of a problem document, with the headers every ACME answer
  // carries.
  /**
   * Writes a problem document with the common headers, recording the refusal,
   * unless an answer was already sent.
   *
   * @param ctx - the request context
   * @param status - the HTTP status
   * @param code - the error code
   * @param body - the problem document
   */
  sendProblem(ctx, status, code, body) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Acme.sendProblem(). status=" + status);
    if (ctx.res.headersSent) {
      // A problem answered while an earlier one was still being counted.
      log.debug("Leaving Acme.sendProblem(). Already answered.");
      return;
    }
    // error-code: none — the code is the caller's, forwarded; this is the
    // helper
    this.record(ctx, { outcome: 'refused', status: status, errorCode: code });
    // THE MODEL DESCRIBES THE WIRE AND DOES NOT RESHAPE IT (#1579): a type or
    // a member the model does not allow is recorded and sent as built.
    this.holdProblem(String(body.type).replace(this.deps.jws.ERROR_PREFIX, ''),
                     body);
    this.commonHeaders(ctx);
    errorCodes.mark(ctx.res, code);
    ctx.res.status(status).type('application/problem+json')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving Acme.sendProblem().");
  }

  // A refusal object from acme_jws.ts or the enrollment core, sent.
  /**
   * Sends a refusal from `acme_jws.ts` or the enrollment core as a problem
   * document.
   *
   * @param ctx - the request context
   * @param refusal - the refusal
   * @param fallbackCode - the code when the refusal carries none
   * @returns null
   */
  sendRefusal(ctx, refusal, fallbackCode) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Acme.sendRefusal().");
    const code = refusal.code || errorCodes.codeOf(refusal) || fallbackCode;
    const extra: Record<string, any> = {};
    if (refusal.algorithms) {
      extra.algorithms = refusal.algorithms;
    }
    if (refusal.subproblems) {
      extra.subproblems = refusal.subproblems;
    }
    log.debug("Leaving Acme.sendRefusal().");
    // error-code: none — forwards the refusal's own code, or the caller's
    return this.acmeProblem(ctx, refusal.status || HttpStatus.BAD_REQUEST,
                            refusal.type || 'malformed',
                            code, refusal.detail || (refusal.errors || [])[0] ||
                            'The request was refused.', extra);
  }

  // An enrollment-core refusal, in ACME's vocabulary. The core's status is the
  // guide and its code is kept, so the audit row names the core's condition.
  /**
   * Sends an enrollment core refusal in ACME's vocabulary, keeping the core's
   * code.
   *
   * @param ctx - the request context
   * @param refusal - the core's refusal
   * @param fallbackCode - the code when the refusal carries none
   * @returns null
   */
  coreRefusal(ctx, refusal, fallbackCode) {
    const { log, errorCodes, core } = this.deps;
    log.debug("Entering Acme.coreRefusal().");
    const code = errorCodes.codeOf(refusal) || fallbackCode;
    const sentence = String((refusal.errors || [])[0] || refusal.why ||
                            'The request was refused.');
    let type = 'serverInternal';
    let status = Number(refusal.status) || HttpStatus.INTERNAL_SERVER_ERROR;
    if (/^STS-ENROLL-005[0-6]$/.test(code)) {
      type = 'rejectedIdentifier';
      status = HttpStatus.BAD_REQUEST;
    } else if (code === 'STS-ENROLL-0031' || code === 'STS-ENROLL-0032' ||
               code === 'STS-ENROLL-0099') {
      type = 'badPublicKey';
      status = HttpStatus.BAD_REQUEST;
    } else if (/^STS-ENROLL-003\d$/.test(code)) {
      type = 'badCSR';
      status = HttpStatus.BAD_REQUEST;
    } else if (/^STS-ENROLL-000[1-3]$/.test(code)) {
      type = 'invalidProfile';
      status = HttpStatus.BAD_REQUEST;
    } else if (code === 'STS-ENROLL-0061') {
      type = 'rateLimited';
      status = HttpStatus.TOO_MANY_REQUESTS;
      ctx.res.set('Retry-After', String(core.retryAfterOf(refusal)));
    } else if (status === HttpStatus.UNAUTHORIZED ||
               status === HttpStatus.FORBIDDEN ||
                 status === HttpStatus.NOT_FOUND ||
               status === HttpStatus.CONFLICT) {
      type = 'unauthorized';
      status = HttpStatus.FORBIDDEN;
    } else if (status === HttpStatus.BAD_REQUEST) {
      type = 'malformed';
    } else {
      status = status >= HttpStatus.INTERNAL_SERVER_ERROR ? status :
        HttpStatus.INTERNAL_SERVER_ERROR;
    }
    log.debug("Leaving Acme.coreRefusal(). type=" + type);
    // error-code: none — forwards the core's code, or the caller's fallback
    return this.acmeProblem(ctx, status, type, code, sentence);
  }

  // ---------------------------------------------------------------------------
  // THE CONTEXT, AND THE THREE CHECKS EVERY ACME REQUEST MAKES BEFORE ANYTHING.
  // ---------------------------------------------------------------------------
  /**
   * Builds a request's context: the request, the response, the operation and
   * its URLs.
   *
   * @param req - the request
   * @param res - its response
   * @param operation - the operation's name
   * @returns the context
   */
  contextOf(req, res, operation) {
    const { log } = this.deps;
    log.debug("Entering Acme.contextOf().");
    log.debug("Leaving Acme.contextOf().");
    return { req: req, res: res, operation: operation, urls: this.urlsFor(req),
             identity: '', principal: null, target: null,
             // Gives a key's lock back, once the handler has ended.
             unlock: null as (() => void) | null };
  }

  // Turned off, over plain HTTP in product mode, or throttled. Answers true
  // when a problem was sent.
  /**
   * Refuses a request when ACME is turned off, the transport is refused (plain
   * HTTP in product mode), or the caller is throttled.
   *
   * @param ctx - the request context
   * @returns true, or a promise of true, when a problem was sent
   */
  gateRefused(ctx) {
    const { log, config, core } = this.deps;
    const self = this;
    log.debug("Entering Acme.gateRefused().");
    if (config.value('acme.enabled') === false) {
      log.debug("Leaving Acme.gateRefused(). Turned off.");
      this.acmeProblem(ctx, HttpStatus.SERVICE_UNAVAILABLE, 'serverInternal',
                       'STS-ACME-0001', 'ACME is ' +
                       'turned off in this realm (acme.enabled).');
      return true;
    }
    const transport = core.transportRefusal(ctx.req, FAMILY);
    if (transport) {
      log.debug("Leaving Acme.gateRefused(). Not over TLS.");
      this.coreRefusal(ctx, transport, 'STS-ACME-0002');
      return true;
    }
    // ASYNCHRONOUS SINCE 2026-09-14 (#46): the throttle is the cluster's one
    // budget, which is a round trip. What it answers is unchanged.
    log.debug("Leaving Acme.gateRefused(). Asking the throttle.");
    return core.throttledShared(FAMILY, ctx.req, ctx.identity || '')
      .then(function (throttled) {
        if (throttled) {
          self.coreRefusal(ctx, throttled, 'STS-ACME-0003');
          return true;
        }
        return false;
      });
  }

  // An exception a handler did not expect is a 500 problem, never a stack
  // trace.
  /**
   * Wraps a route handler in the gate, and turns an exception it did not expect
   * into a 500 problem (STS-ACME-0095).
   *
   * @param operation - the operation's name
   * @param handler - the handler, given the context
   * @returns the express handler
   */
  guarded(operation, handler) {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Acme.guarded(). operation=" + operation);
    log.debug("Leaving Acme.guarded().");
    return function (req, res) {
      const ctx = self.contextOf(req, res, operation);
      Promise.resolve().then(function () {
        return self.gateRefused(ctx);
      }).then(function (refused) {
        if (refused) {
          return null;
        }
        return handler(ctx);
      }).catch(function (e) {
        log.error(errorCodes.tag('STS-ACME-0095') + 'acme: ' + operation +
                  ' threw: ' + ((e && e.stack) || e));
        if (!res.headersSent) {
          self.acmeProblem(ctx, 500, 'serverInternal', 'STS-ACME-0095', 'The ' +
                           'server could not complete the request.');
        }
      }).then(function () {
        // The lock of a key, whatever ended the request (`lockNewKey()`).
        return ctx.unlock ? ctx.unlock() : null;
      });
    };
  }

  /**
   * Answers a method an ACME resource does not answer with 405, `Allow` and a
   * problem document; passes on a path that is no ACME resource.
   *
   * @param req - the request
   * @param res - its response
   * @param next - the next middleware
   */
  methodNotAllowed(req, res, next) {
    const { log } = this.deps;
    log.debug("Entering Acme.methodNotAllowed(). " + req.method + " " +
              req.path);
    const row = ALLOWED_METHODS.filter(function (one) {
      return one.re.test(req.path);
    })[0];
    if (!row) {
      log.debug("Leaving Acme.methodNotAllowed(). Not an ACME resource.");
      return next();
    }
    const ctx = this.contextOf(req, res, 'method-not-allowed');
    res.set('Allow', row.allow);
    log.debug("Leaving Acme.methodNotAllowed(). 405.");
    return this.acmeProblem(ctx, HttpStatus.METHOD_NOT_ALLOWED, 'malformed',
                            'STS-ACME-0026',
                            'This ACME resource answers ' + row.allow +
                            ' (RFC 8555 section 6.3).');
  }

  // ONE ACCOUNT TAKES A KEY AT A TIME, ACROSS THE CLUSTER, whether it opens
  // with the key or changes to it: who comes second waits, catches up with
  // the store and finds the key's account. The lock is given back once the
  // handler has ended AND its unit of work has committed or been rolled back.
  // Either may come first: a client that hangs up ends the unit, and what the
  // handler writes after that is written all the same. False when the refusal
  // has been sent.
  private async lockNewKey(ctx, thumbprint: string): Promise<boolean> {
    const { log, writeScope } = this.deps;
    log.debug("Entering Acme.lockNewKey().");
    const lock = await NEW_KEY_LOCK.acquire({ kind: 'acme', purpose: 'key',
      holderKind: 'thumbprint', holder: thumbprint });
    if (!lock.ok) {
      const code = lock.refusal.errorCode;
      const busy = code === 'STS-ACME-0073';
      this.acmeProblem(ctx, busy ? HttpStatus.CONFLICT
        : HttpStatus.INTERNAL_SERVER_ERROR,
                       busy ? 'malformed' : 'serverInternal', code,
                       lock.refusal.errors[0]);
      log.debug("Leaving Acme.lockNewKey(). Refused.");
      return false;
    }
    let waitsFor = 1;
    const unlock = function (): void {
      log.debug("Entering unlock().");
      waitsFor -= 1;
      if (waitsFor === 0) {
        NEW_KEY_LOCK.release(lock);
      }
      log.debug("Leaving unlock(). Waits for " + waitsFor + ".");
    };
    ctx.unlock = unlock;
    if (writeScope.compensate(unlock)) {
      writeScope.afterCommit(unlock);
      waitsFor += 1;
    }
    log.debug("Leaving Acme.lockNewKey().");
    return true;
  }

  // THE ACCOUNT AS IT IS HELD NOW, for a request that has waited since it read
  // it (#1590): ended, or given another key, it authorizes nothing, and the
  // request is refused as one arriving now would be.
  private standing(ctx, account) {
    const { log, store } = this.deps;
    log.debug("Entering Acme.standing().");
    const now = store.getAccount(account.id);
    if (now && now.status === 'valid' && now.thumbprint ===
        account.thumbprint) {
      log.debug("Leaving Acme.standing(). It stands.");
      return now;
    }
    if (now && now.status === 'valid') {
      log.debug("Leaving Acme.standing(). Another key.");
      this.acmeProblem(ctx, HttpStatus.BAD_REQUEST, 'malformed',
                       'STS-ACME-0024', 'The JWS signature does not verify ' +
                       'with the account key.');
      return null;
    }
    log.debug("Leaving Acme.standing(). Ended.");
    this.acmeProblem(ctx, HttpStatus.FORBIDDEN, 'unauthorized',
                     'STS-ACME-0023', 'The account is ' +
                     ((now && now.status) || 'gone') + '; a deactivated ' +
                     'account authorizes nothing (RFC 8555 section 7.3.6).');
    return null;
  }

  // ---------------------------------------------------------------------------
  // A SIGNED REQUEST (section 6.2), READ AND AUTHENTICATED.
  //
  //   spec.key   'jwk' | 'kid' | 'either'
  //
  // Answers { header, parts, payload, account, jwk } or sends the problem and
  // answers null. The ORDER is the contract: shape before key, the nonce's MAC
  // and expiry before the signature (cheap refusals first), and the nonce SPENT
  // only after the signature verifies — so a forged request cannot burn a nonce
  // a client is holding, and two copies of one signed request cannot both pass.
  // ---------------------------------------------------------------------------
  /**
   * Reads and authenticates a signed request (section 6.2): media type, JWS
   * shape, header, key, the nonce's MAC and expiry, the signature, then the
   * nonce spent once.
   *
   * Sends the problem and answers null on any refusal; the nonce is spent only
   * after the signature verifies.
   *
   * @param ctx - the request context
   * @param spec - `key`: `jwk`, `kid` or `either`
   * @returns `{ header, parts, payload, account, accountKey }`, or null
   */
  async authenticate(ctx, spec) {
    const { log, jws, config, realms, helpers, store, core,
            errorCodes } = this.deps;
    log.debug("Entering Acme.authenticate(). key=" + spec.key);
    const req = ctx.req;
    if (!jws.isJoseJson(req.headers['content-type'])) {
      log.debug("Leaving Acme.authenticate(). Wrong media type.");
      return this.acmeProblem(ctx, HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                              'malformed', 'STS-ACME-0010',
                              'An ACME request body is application/jose+json ' +
                              '(RFC 8555 section 6.2).');
    }
    const max = Number(config.value('acme.maxRequestBytes'));
    const declared = Number(req.headers['content-length'] || 0);
    const actual = req.rawBody ? req.rawBody.length
                               : Buffer.byteLength(String(req.body || ''));
    if (declared > max || actual > max) {
      log.debug("Leaving Acme.authenticate(). Too large.");
      return this.acmeProblem(ctx, HttpStatus.CONTENT_TOO_LARGE, 'malformed',
                              'STS-ACME-0011',
                              'The request body is larger than ' +
                              'acme.maxRequestBytes (' +
                              max +
                              ' bytes).');
    }
    const parts = jws.parseBody(req.body);
    if (!parts.ok) {
      log.debug("Leaving Acme.authenticate(). Not a flattened JWS.");
      return this.sendRefusal(ctx, parts, 'STS-ACME-0012');
    }
    const read = jws.parseProtectedHeader(parts);
    if (!read.ok) {
      log.debug("Leaving Acme.authenticate(). Bad header.");
      return this.sendRefusal(ctx, read, 'STS-ACME-0014');
    }
    const header = read.header;
    const alg = jws.checkAlgorithm(header.alg);
    if (!alg.ok) {
      log.debug("Leaving Acme.authenticate(). Unsupported algorithm.");
      return this.sendRefusal(ctx, alg, 'STS-ACME-0015');
    }
    const hasJwk = header.jwk !== undefined;
    const hasKid = header.kid !== undefined;
    if (hasJwk === hasKid || (spec.key === 'jwk' && !hasJwk) ||
        (spec.key === 'kid' && !hasKid)) {
      log.debug("Leaving Acme.authenticate(). jwk/kid rule.");
      return this.acmeProblem(ctx, HttpStatus.BAD_REQUEST, 'malformed',
                              'STS-ACME-0020', 'The ' +
                              'protected header must carry exactly one of ' +
                              '"jwk" and "kid", and this resource takes ' +
                              (spec.key === 'either' ? 'either'
                                                     : '"' + spec.key + '"') +
                              ' (RFC 8555 section 6.2).');
    }
    const nonce = jws.checkNonce(header.nonce, realms.currentId());
    if (!nonce.ok) {
      log.debug("Leaving Acme.authenticate(). Bad nonce: " + nonce.reason);
      return this.acmeProblem(ctx, HttpStatus.BAD_REQUEST, 'badNonce',
                              nonce.reason === 'expired' ? 'STS-ACME-0017'
                                                         : 'STS-ACME-0016',
                              nonce.reason === 'expired'
                                ? 'The Replay-Nonce has expired. Retry with ' +
                                  'the one on this response.'
                                : 'The Replay-Nonce is missing or is not one ' +
                                  'this server issued in this realm. Retry ' +
                                  'with the one on this response.');
    }
    const expectedUrl = helpers.baseUrlOf(req) + req.path;
    if (header.url !== expectedUrl) {
      log.debug("Leaving Acme.authenticate(). url mismatch.");
      return this.acmeProblem(ctx, HttpStatus.FORBIDDEN, 'unauthorized',
                              'STS-ACME-0019',
                              'The protected header\'s "url" is not the URL ' +
                              'this request was sent to (RFC 8555 section ' +
                              '6.4).');
    }
    let account = null;
    let key = null;
    let accountKey = null;
    if (hasKid) {
      const accountPrefix = ctx.urls.base + '/account/';
      const id = header.kid.indexOf(accountPrefix) === 0
        ? header.kid.slice(accountPrefix.length) : '';
      account = ID_PATTERN.test(id) ? store.getAccount(id) : null;
      ctx.identity = account ? 'account:' + account.id : '';
      if (!account) {
        log.debug("Leaving Acme.authenticate(). No such account.");
        return this.acmeProblem(ctx, HttpStatus.BAD_REQUEST,
                                'accountDoesNotExist',
                                'STS-ACME-0022',
                                'The "kid" is not the URL of an account on ' +
                                'this server in this realm.');
      }
      ctx.principal = 'account:' + account.id;
      ctx.target = account.entry ? core.entryUri(account.entry) : null;
      if (account.status !== 'valid') {
        log.debug("Leaving Acme.authenticate(). Account not valid.");
        return this.acmeProblem(ctx, HttpStatus.FORBIDDEN, 'unauthorized',
                                'STS-ACME-0023',
                                'The account is ' + account.status +
                                '; a deactivated ' +
                                'account authorizes nothing (RFC 8555 ' +
                                'section 7.3.6).');
      }
      if (!jws.algorithmFitsKey(header.alg, account.jwk)) {
        log.debug("Leaving Acme.authenticate(). alg does not fit the account " +
                  "key.");
        return this.acmeProblem(ctx, HttpStatus.BAD_REQUEST, 'malformed',
                                'STS-ACME-0021',
                                'The JWS "alg" cannot have been made with ' +
                                'this account\'s key.');
      }
      key = account.jwk;
    } else {
      accountKey = jws.checkAccountKey(header.jwk, header.alg);
      if (!accountKey.ok) {
        log.debug("Leaving Acme.authenticate(). Bad jwk.");
        return this.sendRefusal(ctx, accountKey, 'STS-ACME-0021');
      }
      ctx.identity = 'key:' + accountKey.thumbprint;
      key = accountKey.jwk;
    }
    const verified = jws.verifyFlattened(parts, key, header.alg);
    if (!verified.ok) {
      log.debug("Leaving Acme.authenticate(). Signature.");
      return this.sendRefusal(ctx, verified, 'STS-ACME-0024');
    }
    // SPENT ACROSS THE CLUSTER SINCE 2026-09-14 (#46): the local map first,
    // then a claim in the store, so two copies of one signed request at two
    // nodes cannot both pass. `acme_store.ts`'s `spendNonceOnce()` argues it,
    // and it is why this function is asynchronous.
    const spent: any = await store.spendNonceOnce(nonce.id, nonce.expiresS);
    if (!spent.ok && spent.reason === 'store') {
      log.error(errorCodes.tag('STS-ACME-0099') +
                'acme: a Replay-Nonce could ' +
                'not be proved unspent (' + spent.why + '); the request is ' +
                'refused.');
      log.debug("Leaving Acme.authenticate(). Nonce store.");
      return this.acmeProblem(ctx, HttpStatus.INTERNAL_SERVER_ERROR,
                              'serverInternal', 'STS-ACME-0099',
                              'The server could not check the Replay-Nonce. ' +
                              'Retry.');
    }
    if (!spent.ok) {
      log.debug("Leaving Acme.authenticate(). Nonce replayed.");
      return this.acmeProblem(ctx, HttpStatus.BAD_REQUEST, 'badNonce',
                              'STS-ACME-0018', 'That ' +
                              'Replay-Nonce has already been used. Retry ' +
                              'with the one on this response.');
    }
    const throttled = await core.throttledShared(FAMILY, req, ctx.identity);
    if (throttled) {
      log.debug("Leaving Acme.authenticate(). Identity throttled.");
      return this.coreRefusal(ctx, throttled, 'STS-ACME-0003');
    }
    const payload = jws.readPayload(parts);
    if (!payload.ok) {
      log.debug("Leaving Acme.authenticate(). Payload unreadable.");
      return this.sendRefusal(ctx, payload, 'STS-ACME-0025');
    }
    // WHAT THE ACCOUNT IS NOW, not what it was before the waits above.
    if (account) {
      account = this.standing(ctx, account);
      if (!account) {
        log.debug("Leaving Acme.authenticate(). The account changed.");
        return null;
      }
    }
    log.debug("Leaving Acme.authenticate(). Authenticated.");
    return { header: header, parts: parts, payload: payload.value,
             account: account, accountKey: accountKey };
  }

  // The account a `kid` request came from must be the one the URL names.
  /**
   * Checks the account that signed a request owns the resource; sends 403
   * otherwise.
   *
   * @param ctx - the request context
   * @param signed - what `authenticate()` answered
   * @param accountId - the resource's account
   * @returns true when it does
   */
  sameAccount(ctx, signed, accountId) {
    const { log } = this.deps;
    log.debug("Entering Acme.sameAccount().");
    if (signed.account.id !== accountId) {
      this.acmeProblem(ctx, HttpStatus.FORBIDDEN, 'unauthorized',
                       'STS-ACME-0027',
                       'The resource belongs to a different account from the ' +
                       'one that signed this request.');
      log.debug("Leaving Acme.sameAccount(). Different account.");
      return false;
    }
    log.debug("Leaving Acme.sameAccount().");
    return true;
  }

  /**
   * Checks a request is POST-as-GET, an empty payload; sends a problem
   * otherwise.
   *
   * @param ctx - the request context
   * @param signed - what `authenticate()` answered
   * @returns true when it is
   */
  requirePostAsGet(ctx, signed) {
    const { log } = this.deps;
    log.debug("Entering Acme.requirePostAsGet().");
    if (signed.payload !== null) {
      this.acmeProblem(ctx, HttpStatus.BAD_REQUEST, 'malformed',
                       'STS-ACME-0025',
                       'This resource is read with POST-as-GET: an empty ' +
                       'payload (RFC 8555 section 6.3).');
      log.debug("Leaving Acme.requirePostAsGet(). A payload.");
      return false;
    }
    log.debug("Leaving Acme.requirePostAsGet().");
    return true;
  }

  /**
   * Sends 404 for a resource not on this server in this realm.
   *
   * @param ctx - the request context
   * @param what - the kind of resource
   * @returns null
   */
  missingResource(ctx, what) {
    const { log } = this.deps;
    log.debug("Entering Acme.missingResource().");
    log.debug("Leaving Acme.missingResource().");
    return this.acmeProblem(ctx, HttpStatus.NOT_FOUND, 'malformed',
                            'STS-ACME-0028',
                            'There is no ' +
                            'such ' + what + ' on this server in this realm.');
  }

  // ---------------------------------------------------------------------------
  // THE SHAPES OF THE RESOURCES (section 7.1).
  // ---------------------------------------------------------------------------
  /**
   * Draws an account resource (section 7.1.2).
   *
   * @param ctx - the request context
   * @param account - the stored account
   * @returns the resource
   */
  accountJson(ctx, account) {
    const { log } = this.deps;
    log.debug("Entering Acme.accountJson().");
    log.debug("Leaving Acme.accountJson().");
    return this.held('account', {
      status: account.status,
      contact: account.contact || [],
      termsOfServiceAgreed: !!account.termsOfServiceAgreed,
      orders: ctx.urls.orders(account.id),
      createdAt: account.createdAt
    });
  }

  /**
   * Tells whether a time has passed.
   *
   * @param when - the time
   * @returns true when it is set and past
   */
  isExpired(when) {
    const { log } = this.deps;
    log.debug("Entering Acme.isExpired().");
    log.debug("Leaving Acme.isExpired().");
    return !!when && new Date(when).getTime() <= Date.now();
  }

  /**
   * Derives an authorization's status: `expired` or `valid`.
   *
   * @param authz - the authorization
   * @returns the status
   */
  authzStatus(authz) {
    const { log } = this.deps;
    log.debug("Entering Acme.authzStatus().");
    if (!authz) {
      log.debug("Leaving Acme.authzStatus(). Gone.");
      return 'invalid';
    }
    if (authz.status !== 'valid') {
      log.debug("Leaving Acme.authzStatus().");
      return authz.status;
    }
    log.debug("Leaving Acme.authzStatus().");
    return this.isExpired(authz.expires) ? 'expired' : 'valid';
  }

  // An order's status is DERIVED on read, for the store's reason: nothing moves
  // it on a timer.
  /**
   * Derives an order's status on read: `valid` and `processing` as stored,
   * otherwise `invalid` when it or an authorization expired, else `ready`.
   *
   * @param order - the order
   * @returns the status
   */
  orderStatus(order) {
    const { log, store } = this.deps;
    const self = this;
    log.debug("Entering Acme.orderStatus().");
    if (order.status === 'valid' || order.status === 'processing') {
      log.debug("Leaving Acme.orderStatus().");
      return order.status;
    }
    if (this.isExpired(order.expires)) {
      log.debug("Leaving Acme.orderStatus(). Expired.");
      return 'invalid';
    }
    const broken = (order.authorizationIds || []).some(function (id) {
      return self.authzStatus(store.getAuthorization(id)) !== 'valid';
    });
    log.debug("Leaving Acme.orderStatus().");
    return broken ? 'invalid' : 'ready';
  }

  /**
   * Draws an order resource (section 7.1.3).
   *
   * @param ctx - the request context
   * @param order - the stored order
   * @returns the resource
   */
  orderJson(ctx, order) {
    const { log } = this.deps;
    log.debug("Entering Acme.orderJson().");
    const status = this.orderStatus(order);
    const out: Record<string, any> = {
      status: status,
      expires: order.expires,
      identifiers: order.identifiers,
      profile: order.profile,
      authorizations: (order.authorizationIds || []).map(function (id) {
        return ctx.urls.authz(id);
      }),
      finalize: ctx.urls.finalize(order.id)
    };
    if (order.replaces) {
      out.replaces = order.replaces;
    }
    if (status === 'valid' && order.certificateId) {
      out.certificate = ctx.urls.cert(order.certificateId);
    }
    log.debug("Leaving Acme.orderJson(). status=" + status);
    return this.held('order', out);
  }

  /**
   * Draws the one challenge of an authorization, sharing its id.
   *
   * @param ctx - the request context
   * @param authz - the authorization
   * @returns the challenge
   */
  challengeJson(ctx, authz) {
    const { log } = this.deps;
    log.debug("Entering Acme.challengeJson().");
    const status = this.authzStatus(authz);
    log.debug("Leaving Acme.challengeJson().");
    return {
      type: CHALLENGE_TYPE,
      url: ctx.urls.challenge(authz.id),
      status: status === 'valid' ? 'valid' : 'invalid',
      validated: authz.validated,
      token: authz.token
    };
  }

  /**
   * Draws an authorization resource (section 7.1.4).
   *
   * @param ctx - the request context
   * @param authz - the stored authorization
   * @returns the resource
   */
  authzJson(ctx, authz) {
    const { log } = this.deps;
    log.debug("Entering Acme.authzJson().");
    const out: Record<string, any> = {
      identifier: authz.identifier,
      status: this.authzStatus(authz),
      expires: authz.expires,
      challenges: [this.challengeJson(ctx, authz)]
    };
    if (authz.wildcard) {
      out.wildcard = true;
    }
    log.debug("Leaving Acme.authzJson().");
    return this.held('authorization', out);
  }

  // ---------------------------------------------------------------------------
  // GET /enroll/acme/directory (section 7.1.1).
  // ---------------------------------------------------------------------------
  /**
   * Draws the directory (section 7.1.1), with `meta.profiles` and the External
   * Account Binding requirement.
   *
   * @param ctx - the request context
   * @returns the directory
   */
  directoryJson(ctx) {
    const { log, core, helpers } = this.deps;
    log.debug("Entering Acme.directoryJson().");
    const profiles = {};
    core.allowedProfiles(FAMILY).forEach(function (id) {
      profiles[id] = PROFILE_DESCRIPTIONS[id] || id;
    });
    log.debug("Leaving Acme.directoryJson().");
    return this.held('directory', {
      newNonce: ctx.urls.newNonce,
      newAccount: ctx.urls.newAccount,
      newOrder: ctx.urls.newOrder,
      revokeCert: ctx.urls.revokeCert,
      keyChange: ctx.urls.keyChange,
      renewalInfo: ctx.urls.renewalInfo,
      meta: {
        externalAccountRequired: true,
        website: helpers.baseUrlOf(ctx.req, 'admin-console') + '/admin/acme',
        profiles: profiles
      }
    });
  }

  // ---------------------------------------------------------------------------
  // POST /enroll/acme/new-order (section 7.4, draft-ietf-acme-profiles, RFC
  // 9773 section 5).
  // ---------------------------------------------------------------------------
  /**
   * Tells whether an order identifier belongs to the account's entry, by a dry
   * run of the enrollment core's naming rule.
   *
   * @param resolved - the account's resolved entry
   * @param identifier - the identifier asked for
   * @returns null when it belongs, otherwise a sentence
   */
  ownershipProblem(resolved, identifier) {
    const { log, core } = this.deps;
    log.debug("Entering Acme.ownershipProblem(). type=" + identifier.type);
    const entry = resolved.entry;
    if (identifier.type === 'permanent-identifier') {
      // The value was reduced to a bare identifier when it named an entry of
      // the account's own kind; a URN naming another kind is still a URN here
      // and can equal no identifier.
      log.debug("Leaving Acme.ownershipProblem().");
      return identifier.value === entry.id ? null
        : 'The permanent-identifier "' + identifier.value.slice(0, 120) +
          '" is not the ' + core.entryLabel(entry) + ' this account is bound ' +
          'to. An account is issued certificates for its own entry only.';
    }
    const requested = { uris: [], dns: [], ips: [], emails: [], upns: [] };
    switch (identifier.type) {
      case 'dns':
        requested.dns.push(identifier.value);
        break;
      case 'ip':
        requested.ips.push(identifier.value);
        break;
      case 'email':
        requested.emails.push(identifier.value);
        break;
    }
    // A DRY RUN of the core's own naming rule, so ownership has one definition.
    const names = core.namesFor(resolved, 'digital-signature', requested);
    log.debug("Leaving Acme.ownershipProblem(). owned=" + names.ok);
    return names.ok ? null : String((names.errors || [])[0]);
  }

  // ---------------------------------------------------------------------------
  // POST /enroll/acme/order/:id — an order, POST-as-GET.
  // ---------------------------------------------------------------------------
  /**
   * Finds the order a URL names and checks the signer owns it; sends the
   * problem otherwise.
   *
   * @param ctx - the request context
   * @param signed - what `authenticate()` answered
   * @returns the order, or null
   */
  ownedOrder(ctx, signed) {
    const { log, store } = this.deps;
    log.debug("Entering Acme.ownedOrder().");
    const id = String(ctx.req.params.id);
    const order = ID_PATTERN.test(id) ? store.getOrder(id) : null;
    if (!order) {
      log.debug("Leaving Acme.ownedOrder(). None.");
      this.missingResource(ctx, 'order');
      return null;
    }
    if (!this.sameAccount(ctx, signed, order.accountId)) {
      log.debug("Leaving Acme.ownedOrder(). Not this account's.");
      return null;
    }
    log.debug("Leaving Acme.ownedOrder().");
    return order;
  }

  // ---------------------------------------------------------------------------
  // POST /enroll/acme/order/:id/finalize (section 7.4).
  //
  // **THE CSR MUST NAME EXACTLY THE ORDER'S IDENTIFIERS** — section 7.4's
  // sentence, read as a set: every subjectAltName and a common name each count
  // as one identifier of the order, nothing may be left over on either side,
  // and a name of a kind the order cannot contain is refused as badCSR rather
  // than dropped. The one exception is the user principal name otherName on a
  // smartcard-logon order, which is not an ACME identifier type and which the
  // enrollment core holds to the entry's own userPrincipalName or mail.
  // ---------------------------------------------------------------------------
  /**
   * Checks a CSR names exactly the order's identifiers, as a set: nothing left
   * over on either side, and no name of a kind the order cannot contain.
   *
   * @param csr - the parsed CSR
   * @param order - the order
   * @param entry - the account's entry
   * @returns null when it does, otherwise a sentence
   */
  csrNamesProblem(csr, order, entry) {
    const { log, jws, core } = this.deps;
    log.debug("Entering Acme.csrNamesProblem().");
    const want = {};
    const keyOf = function (type, value) {
      return type + ':' + (type === 'email' || type === 'dns'
                           ? String(value).toLowerCase() : String(value));
    };
    order.identifiers.forEach(function (one) {
      want[keyOf(one.type, one.value)] = true;
    });
    const have = {};
    const add = function (type, value) {
      const normal = jws.normalIdentifier(type, value);
      if (!normal) {
        return false;
      }
      have[keyOf(type, normal)] = true;
      return true;
    };
    const requested = csr.requested || {};
    const bad = [];
    (requested.dns || []).forEach(function (one) {
      if (!add('dns', one)) {
        bad.push('dNSName ' + one);
      }
    });
    (requested.ips || []).forEach(function (one) {
      if (!add('ip', one)) {
        bad.push('iPAddress ' + one);
      }
    });
    (requested.emails || []).forEach(function (one) {
      if (!add('email', one)) {
        bad.push('rfc822Name ' + one);
      }
    });
    (requested.uris || []).forEach(function (one) {
      const named = core.entryFromUri(one);
      // Either spelling of a person (#1827), but `urn:sts:sa:` only of a
      // service account.
      if (named && named.kind === entry.kind &&
          !core.serviceAccountUriRefusal(one)) {
        have[keyOf('permanent-identifier', named.id)] = true;
      } else {
        bad.push('URI ' + one);
      }
    });
    if ((requested.upns || []).length && order.profile !== 'smartcard-logon') {
      bad.push('a user principal name, which only a smartcard-logon order ' +
               'carries');
    }
    if (csr.commonName) {
      const cn = String(csr.commonName);
      const match = IDENTIFIER_TYPES
        .map(function (type) { return keyOf(type, cn); })
        .filter(function (key) { return want[key]; })[0];
      if (match) {
        have[match] = true;
      } else {
        bad.push('the common name "' + cn.slice(0, 120) + '"');
      }
    }
    Object.keys(have).forEach(function (key) {
      if (!want[key]) {
        bad.push(key);
      }
    });
    if (bad.length) {
      log.debug("Leaving Acme.csrNamesProblem(). A name the order does not " +
                "hold.");
      return 'The CSR names ' + bad.slice(0, 5).join(', ') + ', which ' +
             (bad.length === 1 ? 'is' : 'are') + ' not an identifier of this ' +
             'order (RFC 8555 section 7.4).';
    }
    const missing = Object.keys(want).filter(function (key) {
      return !have[key];
    });
    if (missing.length) {
      log.debug("Leaving Acme.csrNamesProblem(). The order names more.");
      return 'The CSR does not name ' + missing.slice(0, 5).join(', ') + ', ' +
             'which the order does. It must indicate exactly the order\'s ' +
             'identifiers (RFC 8555 section 7.4).';
    }
    log.debug("Leaving Acme.csrNamesProblem(). Exactly the order's " +
              "identifiers.");
    return null;
  }

  // ---------------------------------------------------------------------------
  // POST /enroll/acme/authz/:id (sections 7.5 and 7.5.2) and
  // POST /enroll/acme/challenge/:id (section 7.5.1). One challenge per
  // authorization, sharing its id.
  // ---------------------------------------------------------------------------
  /**
   * Finds the authorization a URL names and checks the signer owns it; sends
   * the problem otherwise.
   *
   * @param ctx - the request context
   * @param signed - what `authenticate()` answered
   * @returns the authorization, or null
   */
  ownedAuthz(ctx, signed) {
    const { log, store } = this.deps;
    log.debug("Entering Acme.ownedAuthz().");
    const id = String(ctx.req.params.id);
    const authz = ID_PATTERN.test(id) ? store.getAuthorization(id) : null;
    if (!authz) {
      log.debug("Leaving Acme.ownedAuthz(). None.");
      this.missingResource(ctx, 'authorization');
      return null;
    }
    if (!this.sameAccount(ctx, signed, authz.accountId)) {
      log.debug("Leaving Acme.ownedAuthz(). Not this account's.");
      return null;
    }
    log.debug("Leaving Acme.ownedAuthz().");
    return authz;
  }

  // ---------------------------------------------------------------------------
  // POST /enroll/acme/cert/:id (section 7.4.2): the certificate, the family
  // Issuing CA and the realm Intermediate. The service Root is not in the
  // chain, as RFC 5246 section 7.4.2 and every ACME client expect: a relying
  // party that trusts it already holds it.
  // ---------------------------------------------------------------------------
  /**
   * Tells whether a certificate is self-signed.
   *
   * @param pem - the certificate
   * @returns true when its subject is its issuer and it verifies under its own
   * key
   */
  isSelfSigned(pem) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering Acme.isSelfSigned().");
    let self = false;
    try {
      const cert = stsCrypto.parseCertificate(pem);
      self = cert.subject === cert.issuer && cert.checkIssued(cert);
    } catch (e) {
      log.debug("Caught in Acme.isSelfSigned(): " + ((e && e.message) || e));
      self = false;
    }
    log.debug("Leaving Acme.isSelfSigned(). self=" + self);
    return self;
  }

  // ---------------------------------------------------------------------------
  // WHICH CELL ANSWERS AN ACME REQUEST (#98 D10), decided FIRST — before the
  // gate, the throttle, the JWS's signature or its nonce — because everything
  // an ACME request touches is the cell's that made it (`acme.*` is cell
  // tier) and a Replay-Nonce and an EAB key are spent where they are checked.
  // Four ways, one per thing a request can carry:
  //
  //   * **A path** naming an account, order, authorization, challenge or
  //     certificate: the edge reads its tag (the placement table's
  //     `/enroll/acme/<kind>` rows) and this is never reached elsewhere.
  //   * **A `kid`** — every request after newAccount — names the account's
  //     URL, whose last segment carries the tag of the cell that holds it:
  //     newOrder, keyChange, revokeCert by account, an account's orders.
  //   * **A newAccount's External Account Binding** names the entry its key
  //     was issued for (`cert_enrollment.ts`'s `credentialId()`): a person's
  //     request goes to their home cell, where the key is and where the
  //     account will be bound for life; an application's to the cell that
  //     minted the key, which holds its binding claim.
  //   * **Nothing that says where**: a newAccount with no binding (RFC 8555
  //     section 7.3.1's "find the account for this key"), a revokeCert
  //     signed by the certificate's own key, and RFC 9773's renewal-info.
  //     The first and last are asked of every other cell over the channel
  //     (`acme-held`, a lookup that spends nothing) and relayed to the one
  //     that holds the row; a revokeCert by the certificate's key goes to
  //     the home of the entry the certificate names. If a cell cannot be
  //     asked, the request is refused 503 rather than answered "no such
  //     account" by a cell that could not know (#98 D6, fail-closed).
  //
  // Everything read here is READ, NOT BELIEVED: a header, a payload member,
  // a certificate's subjectAltName. It chooses only where the request is
  // checked, and the cell it is sent to checks all of it. The one thing a
  // relay changes is the nonce: a Replay-Nonce is valid only in the cell
  // that issued it (`acme_jws.ts`'s `nonceMac()`), so the owning cell
  // answers `badNonce` with one of its own the first time, and the client's
  // retry — placed on the same cell by the same rule — is accepted. A
  // single-cell service places nothing.
  // ---------------------------------------------------------------------------
  /**
   * Relays an ACME request to the cell that holds what it is about, when
   * that is another cell.
   *
   * @param req - the request, its body read
   * @param res - the response
   * @returns a promise of true when the request was answered here (relayed,
   *   or refused because a cell could not be asked)
   */
  async placeRequest(req, res): Promise<boolean> {
    const { log, jws, core, store, realms, helpers, cells,
            cellPlacement } = this.deps;
    log.debug("Entering Acme.placeRequest().");
    if (!cells.isMulti() || req.stsCellRelay) {
      log.debug("Leaving Acme.placeRequest(). Here.");
      return false;
    }
    const realmId = realms.currentId();
    const path = String(req.path || '');
    if (req.method === 'GET' && /^\/renewal-info\/[^/]+$/.test(path)) {
      const certId = jws.parseCertId(decodeURIComponent(path.slice(14)));
      if (!certId || store.certificateByCertId(certId.certId)) {
        log.debug("Leaving Acme.placeRequest(). renewal-info here.");
        return false;
      }
      log.debug("Leaving Acme.placeRequest(). renewal-info: asking.");
      return this.relayToHolder(req, res, realmId, 'certId', certId.certId,
                                'acme:renewal-info');
    }
    if (req.method !== 'POST') {
      log.debug("Leaving Acme.placeRequest(). Not a signed request.");
      return false;
    }
    const parts = jws.parseBody(req.body);
    const read = parts.ok ? jws.parseProtectedHeader(parts) : null;
    if (!read || !read.ok) {
      log.debug("Leaving Acme.placeRequest(). Unreadable; refused here.");
      return false;
    }
    const header = read.header;
    if (typeof header.kid === 'string') {
      const m = /\/account\/([A-Za-z0-9_-]{8,64})$/.exec(header.kid);
      log.debug("Leaving Acme.placeRequest(). By the account.");
      return m ? cellPlacement.relayIfElsewhere(req, res, m[1],
                                                'acme:account')
               : false;
    }
    if (header.jwk === undefined) {
      log.debug("Leaving Acme.placeRequest(). No key; refused here.");
      return false;
    }
    const payload = jws.readPayload(parts);
    const body = payload.ok && payload.value &&
      typeof payload.value === 'object' ? payload.value : {};
    if (path === '/new-account') {
      const key = jws.checkAccountKey(header.jwk, header.alg);
      if (!key.ok) {
        log.debug("Leaving Acme.placeRequest(). A bad key; refused here.");
        return false;
      }
      if (body.externalAccountBinding) {
        const eab = jws.parseEab(body.externalAccountBinding,
                                 helpers.baseUrlOf(req) + PREFIX +
                                 '/new-account', key.thumbprint);
        const entry = eab.ok ? core.entryOfCredentialId('eab', eab.kid)
                             : null;
        if (!entry) {
          log.debug("Leaving Acme.placeRequest(). An EAB refused here.");
          return false;
        }
        log.debug("Leaving Acme.placeRequest(). By the EAB key.");
        return entry.kind === 'person'
          ? cellPlacement.relayToHome(req, res, realmId, 'name', entry.id,
                                      'acme:eab')
          : cellPlacement.relayIfElsewhere(req, res, eab.kid, 'acme:eab');
      }
      if (store.accountByThumbprint(key.thumbprint)) {
        log.debug("Leaving Acme.placeRequest(). The account is here.");
        return false;
      }
      log.debug("Leaving Acme.placeRequest(). An account by key: asking.");
      return this.relayToHolder(req, res, realmId, 'thumbprint',
                                key.thumbprint, 'acme:account-by-key');
    }
    if (path === '/revoke-cert' && typeof body.certificate === 'string') {
      const der = jws.decodeB64url(body.certificate, false);
      const entry = der ? core.entryNamedByCertificate(der) : null;
      log.debug("Leaving Acme.placeRequest(). By the certificate's entry.");
      return entry && entry.kind === 'person'
        ? cellPlacement.relayToHome(req, res, realmId, 'name', entry.id,
                                    'acme:revoke-cert')
        : false;
    }
    log.debug("Leaving Acme.placeRequest(). Here.");
    return false;
  }

  /**
   * Asks every other cell whether it holds an account for a key or a
   * certificate for an RFC 9773 identifier, and relays the request to the
   * one that does.
   *
   * @param req - the request
   * @param res - the response
   * @param realmId - the realm
   * @param kind - `thumbprint` or `certId`
   * @param value - the account key's thumbprint, or the certificate's id
   * @param reason - what it is, for the log
   * @returns a promise of true when the request was answered here
   */
  async relayToHolder(req, res, realmId, kind, value,
                      reason): Promise<boolean> {
    const { log, jws, cells, cellChannel, cellPlacement,
            errorCodes } = this.deps;
    log.debug("Entering Acme.relayToHolder(). " + kind);
    let unreachable = false;
    const answers = await Promise.all(cells.peers().map(function (peer) {
      return cellChannel.call(peer.id, 'acme-held', {
        realm: realmId, kind: kind, value: value
      }).then(function (answer: any) {
        return answer && answer.held === true ? peer.id : '';
      }, function (err: any) {
        log.warn(errorCodes.tag('STS-CELL-0100') + 'acme: cell "' + peer.id +
                 '" could not be asked whether it holds the ACME ' +
                 (kind === 'thumbprint' ? 'account' : 'certificate') +
                 ' a request names (' + ((err && err.message) || err) +
                 ').');
        unreachable = true;
        return '';
      });
    }));
    const holder = answers.filter(function (one) {
      return !!one;
    })[0];
    if (holder) {
      log.debug("Leaving Acme.relayToHolder(). Relayed to " + holder + ".");
      await cellChannel.relay(req, res, holder, {
        reason: reason, body: cellPlacement.serialisedBody(req) });
      return true;
    }
    if (unreachable) {
      log.debug("Leaving Acme.relayToHolder(). A cell could not be asked.");
      // Sent without `acmeProblem()`'s count against the caller: a region
      // this service cannot reach is not the client's refusal to be
      // throttled for.
      const ctx = this.contextOf(req, res, 'placement');
      res.set('Retry-After', '30');
      this.sendProblem(ctx, HttpStatus.SERVICE_UNAVAILABLE, 'STS-CELL-0100', {
        type: jws.ERROR_PREFIX + 'serverInternal', status:
          HttpStatus.SERVICE_UNAVAILABLE,
        detail: 'This service cannot reach every region that might hold ' +
                'that ' + (kind === 'thumbprint' ? 'account' : 'certificate') +
                ' just now. Retry shortly.' });
      return true;
    }
    log.debug("Leaving Acme.relayToHolder(). Nobody holds it; here.");
    return false;
  }

  /**
   * Answers another cell's `acme-held` question: whether this cell holds an
   * account for a key, or a certificate for an RFC 9773 identifier, in a
   * realm. A lookup; it spends and records nothing.
   *
   * @param body - `realm`, `kind` (`thumbprint` or `certId`) and `value`
   * @returns `{ held }`
   */
  answerHeld(body): { held: boolean } {
    const { log, realms, store } = this.deps;
    log.debug("Entering Acme.answerHeld().");
    const asked = String((body && body.realm) || '');
    const realm = realms.get(asked) ||
      (asked ? null : realms.get(realms.DEFAULT_ID));
    const value = String((body && body.value) || '');
    if (!realm || !value) {
      log.debug("Leaving Acme.answerHeld(). No realm or value.");
      return { held: false };
    }
    let held = false;
    realms.run(realm, function () {
      held = body.kind === 'thumbprint' ? !!store.accountByThumbprint(value)
        : body.kind === 'certId' ? !!store.certificateByCertId(value)
          : false;
    });
    log.debug("Leaving Acme.answerHeld(). " + held);
    return { held: held };
  }

  // THE ROUTES, registered where they always were: the module exports
  // this, and `common/protocol_stack.ts` calls it (#50, R1) at the point
  // where requiring the module used to register them, so the route order
  // is unchanged (rule 1). Nothing calls it at load.
  /**
   * Registers every `/enroll/acme` route and the 405 middleware after them;
   * called by the composition root at this module's place in the route order.
   *
   * @param app - the express app
   */
  registerRoutes(app: RouteApp): void {
    const { log, jws, store, core, errorCodes, audit, validation, config,
            claims, realms, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering Acme.registerRoutes().");
    // WHICH CELL ANSWERS (#98 D10) — see `placeRequest()`. Above every ACME
    // route, so nothing below runs in a cell that does not hold the request.
    // The lookup other cells ask of this one goes on the channel beside it.
    this.deps.cellChannel.registerOp('acme-held', function (body: any) {
      return self.answerHeld(body);
    }, { reads: true });
    app.use(PREFIX, function (req: any, res: any, next: () => void): void {
      log.debug("Entering the ACME cell placement.");
      self.placeRequest(req, res).then(function (answered: boolean) {
        log.debug("Leaving the ACME cell placement. " +
                  (answered ? 'Answered.' : 'Here.'));
        if (!answered) {
          next();
        }
      }, function (e: any) {
        log.debug("Caught in the ACME cell placement: " +
                  ((e && e.message) || e));
        // A placement that failed is served here, which is what an unknown
        // account or entry is: the route refuses it for its own reasons.
        next();
      });
    });
    app.get(PREFIX + '/directory', this.guarded('directory', function (ctx) {
      log.debug("Entering the ACME directory.");
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
      self.sendJson(ctx, 200, self.directoryJson(ctx));
      log.debug("Leaving the ACME directory.");
    }));

    // -------------------------------------------------------------------------
    // HEAD|GET /enroll/acme/new-nonce (section 7.2): 200 to a HEAD, 204 to a
    // GET.
    // -------------------------------------------------------------------------
    app.head(PREFIX + '/new-nonce', this.guarded('new-nonce', function (ctx) {
      log.debug("Entering the ACME new-nonce HEAD.");
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
      self.commonHeaders(ctx);
      ctx.res.status(HttpStatus.OK).end();
      log.debug("Leaving the ACME new-nonce HEAD.");
    }));

    app.get(PREFIX + '/new-nonce', this.guarded('new-nonce', function (ctx) {
      log.debug("Entering the ACME new-nonce GET.");
      self.record(ctx, { outcome: 'answered', status: HttpStatus.NO_CONTENT });
      self.commonHeaders(ctx);
      ctx.res.status(HttpStatus.NO_CONTENT).end();
      log.debug("Leaving the ACME new-nonce GET.");
    }));

    // -------------------------------------------------------------------------
    // POST /enroll/acme/new-account (sections 7.3, 7.3.1, 7.3.4).
    // -------------------------------------------------------------------------
    app.post(PREFIX + '/new-account',
             this.guarded('new-account', async function (ctx) {
      log.debug("Entering the ACME new-account.");
      const signed = await self.authenticate(ctx, { key: 'jwk' });
      if (!signed) {
        log.debug("Leaving the ACME new-account. Refused.");
        return;
      }
      const checked = jws.checkPayload(signed.payload || {},
                                       jws.schemas.NEW_ACCOUNT, 'newAccount');
      if (!checked.ok || signed.payload === null) {
        log.debug("Leaving the ACME new-account. Bad payload.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0025',
                                checked.ok ?
                                'A newAccount request carries a payload.'
                                           : checked.detail);
      }
      const body = checked.value;
      const thumbprint = signed.accountKey.thumbprint;
      const existing = store.accountByThumbprint(thumbprint);
      if (existing) {
        ctx.principal = 'account:' + existing.id;
        ctx.target = existing.entry ? core.entryUri(existing.entry) : null;
        self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
        log.debug("Leaving the ACME new-account. Existing account.");
        return self.sendJson(ctx, 200, self.accountJson(ctx, existing),
                             ctx.urls.account(existing.id));
      }
      if (body.onlyReturnExisting === true) {
        log.debug("Leaving the ACME new-account. None exists.");
        return self.acmeProblem(ctx, 400, 'accountDoesNotExist',
                                'STS-ACME-0030', 'No ' +
                                'account exists for this key in this realm.');
      }
      const contacts = jws.checkContacts(body.contact);
      if (!contacts.ok) {
        log.debug("Leaving the ACME new-account. Bad contact.");
        return self.sendRefusal(ctx, contacts, 'STS-ACME-0037');
      }
      if (!body.externalAccountBinding) {
        log.debug("Leaving the ACME new-account. No EAB.");
        return self.acmeProblem(ctx, 403, 'externalAccountRequired',
                                'STS-ACME-0031',
                                'This server requires an External Account ' +
                                'Binding (RFC 8555 section 7.3.4). An EAB ' +
                                'key is issued for one person or ' +
                                'application on the user portal, the ' +
                                'console or /admin-api.');
      }
      const eab = jws.parseEab(body.externalAccountBinding, ctx.urls.newAccount,
                               thumbprint);
      if (!eab.ok) {
        log.debug("Leaving the ACME new-account. EAB malformed.");
        return self.sendRefusal(ctx, eab, 'STS-ACME-0032');
      }
      ctx.principal = 'eab:' + eab.kid;
      ctx.identity = 'eab:' + eab.kid;
      const found = core.findEab(eab.kid);
      if (!found) {
        log.debug("Leaving the ACME new-account. Unknown EAB key.");
        return self.acmeProblem(ctx, 403, 'unauthorized', 'STS-ACME-0033',
                                'The External Account Binding key is not ' +
                                'known in this realm.');
      }
      // THE MAC FIRST: nothing about the key's state is told to a caller who
      // cannot prove they hold it.
      if (!jws.verifyEabMac(eab, found.hmacKey)) {
        log.debug("Leaving the ACME new-account. EAB MAC.");
        return self.acmeProblem(ctx, 403, 'unauthorized', 'STS-ACME-0034',
                                'The External Account Binding does not ' +
                                'verify with the key issued under that key ' +
                                'id.');
      }
      if (found.expired && !found.boundAccount) {
        log.debug("Leaving the ACME new-account. EAB expired.");
        return self.acmeProblem(ctx, 403, 'unauthorized', 'STS-ACME-0035',
                                'The External Account Binding key has ' +
                                'expired.');
      }
      ctx.target = core.entryUri(found.entry);
      const resolved = core.resolveEntry(found.entry.kind, found.entry.id);
      if (!resolved.ok) {
        log.debug("Leaving the ACME new-account. The entry is gone.");
        return self.acmeProblem(ctx, 403, 'unauthorized', 'STS-ACME-0048',
                                'The entry that External Account Binding key ' +
                                'was issued for no longer exists in this ' +
                                'realm.');
      }
      // THE BINDING IS THE ACCOUNT'S, not its first key's (#1590): once the
      // account has another key, the first opens nothing, and nor does that
      // key with a second binding. A binding whose account nobody holds (the
      // request was cut off, or a store kept only for the process was started
      // again) still opens it. Asked before the binding is spent, and again
      // after the wait.
      const spent = function (why) {
        self.acmeProblem(ctx, 403, 'unauthorized', 'STS-ACME-0103', why);
      };
      const keySpent = 'This account key has already opened an account.';
      if (store.accountOpenedBy(thumbprint)) {
        log.debug("Leaving the ACME new-account. The key opened one before.");
        return spent(keySpent);
      }
      if (!await self.lockNewKey(ctx, thumbprint)) {
        log.debug("Leaving the ACME new-account. The key's lock.");
        return;
      }
      const answerOpened = function (opened) {
        ctx.principal = 'account:' + opened.id;
        self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
        return self.sendJson(ctx, 200, self.accountJson(ctx, opened),
                             ctx.urls.account(opened.id));
      };
      const taken = store.accountByThumbprint(thumbprint);
      if (taken) {
        log.debug("Leaving the ACME new-account. The key was taken.");
        return answerOpened(taken);
      }
      // ONCE ACROSS THE CLUSTER (2026-09-14, #46): the key id is claimed before
      // the binding is written, so two accounts at two nodes cannot both bind
      // it.
      // `common/cert_enrollment.ts`'s `bindEabOnce()` argues it.
      const bound = await core.bindEabOnce(eab.kid, thumbprint);
      if (!bound.ok) {
        log.debug("Leaving the ACME new-account. Bind refused.");
        return self.acmeProblem(ctx, 403, 'unauthorized',
                                errorCodes.codeOf(bound) || 'STS-ACME-0036',
                                String((bound.errors || [])[0] ||
                                       'The External Account Binding key ' +
                                       'could not bind this account.'));
      }
      // The same request, answered while this one waited.
      const opened = store.accountByThumbprint(thumbprint);
      if (opened) {
        log.debug("Leaving the ACME new-account. Opened meanwhile.");
        return answerOpened(opened);
      }
      if (store.accountOfEab(eab.kid) || store.accountOpenedBy(thumbprint)) {
        log.debug("Leaving the ACME new-account. One was opened.");
        return spent(store.accountOpenedBy(thumbprint) ? keySpent
          : 'That External Account Binding key has already bound another ' +
            'account.');
      }
      const account = store.createAccount({
        jwk: signed.accountKey.jwk,
        thumbprint: thumbprint,
        contact: contacts.contacts,
        termsOfServiceAgreed: body.termsOfServiceAgreed === true,
        eabKid: eab.kid,
        entry: found.entry,
        // The entry's own identity, beside its name (2026-11-16): see
        // sameHolder().
        entryUuid: resolved.uuid || ''
      });
      ctx.principal = 'account:' + account.id;
      audit.record({
        category: 'protocol', action: 'enrollment.acme.account.create',
        protocol: 'ACME', outcome: 'success', actor: 'eab:' + eab.kid,
        target: core.entryUri(found.entry),
        summary: 'an ACME account was created and bound for life to the ' +
                 core.entryLabel(found.entry),
        detail: { account: account.id, kid: eab.kid }
      });
      self.record(ctx, { outcome: 'redeemed', status: HttpStatus.CREATED });
      log.debug("Leaving the ACME new-account. Created " + account.id + ".");
      return self.sendJson(ctx, 201, self.accountJson(ctx, account),
                           ctx.urls.account(account.id));
    }));

    // -------------------------------------------------------------------------
    // POST /enroll/acme/account/:id (sections 7.3.2 and 7.3.6).
    // -------------------------------------------------------------------------
    app.post(PREFIX + '/account/:id',
             this.guarded('account', async function (ctx) {
      log.debug("Entering the ACME account.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      if (!signed ||
          !self.sameAccount(ctx, signed, String(ctx.req.params.id))) {
        log.debug("Leaving the ACME account. Refused.");
        return;
      }
      let account = signed.account;
      if (signed.payload !== null) {
        const checked = jws.checkPayload(signed.payload,
                                         jws.schemas.ACCOUNT_UPDATE, 'account');
        if (!checked.ok) {
          log.debug("Leaving the ACME account. Bad payload.");
          return self.sendRefusal(ctx, checked, 'STS-ACME-0025');
        }
        const update = checked.value;
        if (update.status !== undefined && update.status !== 'deactivated') {
          log.debug("Leaving the ACME account. Bad status.");
          return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0038',
                                  'The only status a client may set on its ' +
                                  'account is "deactivated" (RFC 8555 ' +
                                  'section 7.3.6).');
        }
        if (update.contact !== undefined) {
          const contacts = jws.checkContacts(update.contact);
          if (!contacts.ok) {
            log.debug("Leaving the ACME account. Bad contact.");
            return self.sendRefusal(ctx, contacts, 'STS-ACME-0037');
          }
          account = store.setContact(account, contacts.contacts);
        }
        if (update.status === 'deactivated') {
          account = store.deactivateAccount(account);
          core.moveEabBinding(account.eabKid, 'deactivated:' +
                              account.thumbprint);
          audit.record({
            category: 'protocol', action: 'enrollment.acme.account.deactivate',
            protocol: 'ACME', outcome: 'success',
            actor: 'account:' + account.id,
            target: ctx.target || '',
            summary: 'an ACME account deactivated itself',
            detail: { account: account.id }
          });
        }
      }
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
      log.debug("Leaving the ACME account.");
      return self.sendJson(ctx, 200, self.accountJson(ctx, account),
                           ctx.urls.account(account.id));
    }));

    // -------------------------------------------------------------------------
    // POST /enroll/acme/account/:id/orders (section 7.1.2.1), paged with
    // `page`.
    // -------------------------------------------------------------------------
    app.post(PREFIX + '/account/:id/orders',
             this.guarded('orders', async function (ctx) {
      log.debug("Entering the ACME orders list.");
      const query = validation.check(ctx.req, 'query', ORDERS_QUERY);
      if (!query.ok) {
        log.debug("Leaving the ACME orders list. Bad query.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0082',
                                'The orders list takes one query parameter, ' +
                                '"page": ' +
                                query.detail);
      }
      const signed = await self.authenticate(ctx, { key: 'kid' });
      if (!signed ||
          !self.sameAccount(ctx, signed, String(ctx.req.params.id)) ||
          !self.requirePostAsGet(ctx, signed)) {
        log.debug("Leaving the ACME orders list. Refused.");
        return;
      }
      const ids = (signed.account.orderIds || []).filter(function (id) {
        const order = store.getOrder(id);
        return order && self.orderStatus(order) !== 'invalid';
      });
      const page = Number(query.value.page || 1);
      const shown = ids.slice((page - 1) * ORDERS_PER_PAGE,
                              page * ORDERS_PER_PAGE);
      if (page * ORDERS_PER_PAGE < ids.length) {
        ctx.res.append('Link', '<' + ctx.urls.orders(signed.account.id) +
                       '?page=' + (page + 1) + '>;rel="next"');
      }
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
      log.debug("Leaving the ACME orders list. " + shown.length + " shown.");
      return self.sendJson(ctx, 200, self.held('orders', {
        orders: shown.map(function (id) {
          return ctx.urls.order(id);
        }) }));
    }));

    app.post(PREFIX + '/new-order',
             this.guarded('new-order', async function (ctx) {
      log.debug("Entering the ACME new-order.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      if (!signed) {
        log.debug("Leaving the ACME new-order. Refused.");
        return;
      }
      const checked = signed.payload === null
        ? jws.refusal('malformed', 400, 'STS-ACME-0025', 'A newOrder request ' +
                      'carries a payload.')
        : jws.checkPayload(signed.payload, jws.schemas.NEW_ORDER, 'newOrder');
      if (!checked.ok) {
        log.debug("Leaving the ACME new-order. Bad payload.");
        return self.sendRefusal(ctx, checked, 'STS-ACME-0025');
      }
      const body = checked.value;
      const account = signed.account;
      if (body.notBefore !== undefined || body.notAfter !== undefined) {
        log.debug("Leaving the ACME new-order. Validity requested.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0043',
                                'This server does not accept "notBefore" or ' +
                                '"notAfter": a certificate\'s validity is ' +
                                'acme.certificateLifetimeDays from issuance, ' +
                                'shortened to the Issuing CA\'s own.');
      }
      // A NAMED profile is checked here, before a single identifier is read,
      // as it always was. An order naming none has its profile chosen from its
      // identifiers once they are parsed, below (#252).
      let profile = null;
      if (body.profile) {
        // The account's entry: an application's own AllowedProfiles narrows
        // the realm's (2026-10-01), refused as `invalidProfile` like any
        // profile the server does not offer here.
        profile = core.checkProfile(FAMILY, body.profile, account.entry);
        if (!profile.ok) {
          log.debug("Leaving the ACME new-order. Profile refused.");
          return self.acmeProblem(ctx, 400, 'invalidProfile', 'STS-ACME-0044',
                                  String((profile.errors || [])[0]));
        }
        ctx.profile = profile.profile;
      }
      const resolved = core.resolveEntry(account.entry.kind, account.entry.id);
      if (!resolved.ok || !self.sameHolder(account, resolved)) {
        log.debug("Leaving the ACME new-order. The entry is gone.");
        return self.acmeProblem(ctx, 403, 'unauthorized', 'STS-ACME-0048',
                                'The entry this account is bound to no ' +
                                'longer exists in this realm.');
      }
      const identifiers = [];
      const seen = {};
      const unsupported = [];
      for (let i = 0; i < body.identifiers.length; i++) {
        const one = body.identifiers[i];
        if (IDENTIFIER_TYPES.indexOf(one.type) < 0) {
          unsupported.push({ type: 'unsupportedIdentifier',
                             detail: 'This server issues for dns, ip, email ' +
                                     'and permanent-identifier identifiers.',
                             identifier: { type: String(one.type).slice(0, 64),
                                           value: String(one.value)
                                             .slice(0, 256) } });
          continue;
        }
        let value = jws.normalIdentifier(one.type, one.value);
        if (one.type === 'permanent-identifier' && value) {
          // `urn:sts:sa:` of somebody who is not a service account (#1827).
          const notOne = core.serviceAccountUriRefusal(value);
          if (notOne) {
            log.debug("Leaving the ACME new-order. Not a service account.");
            return self.acmeProblem(ctx, 400, 'rejectedIdentifier',
                                    'STS-ENROLL-0097', notOne.why);
          }
          const named = core.entryFromUri(value);
          value = named && named.kind === account.entry.kind ? named.id : value;
        }
        if (!value) {
          log.debug("Leaving the ACME new-order. Malformed identifier.");
          return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0041',
                                  'The ' +
                                  one.type + ' identifier "' +
                                  String(one.value).slice(0, 120) +
                                  '" is not a well-formed value of that type.');
        }
        const key = one.type + ':' + (one.type === 'email' ? value.toLowerCase()
                                                           : value);
        if (seen[key]) {
          log.debug("Leaving the ACME new-order. Duplicate identifier.");
          return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0046',
                                  'The identifier ' + key.slice(0, 160) +
                                  ' appears twice.');
        }
        seen[key] = true;
        identifiers.push({ type: one.type, value: value });
      }
      if (unsupported.length) {
        log.debug("Leaving the ACME new-order. Unsupported identifiers.");
        return self.acmeProblem(ctx, 400, 'unsupportedIdentifier',
                                'STS-ACME-0040',
                                unsupported.length +
                                ' identifier(s) are of a type ' +
                                'this server does not issue for.',
                                { subproblems: unsupported });
      }
      // NO PROFILE NAMED: `tls-server` for an order of host names only, the
      // realm's `acme.defaultProfile` otherwise — the rule is the core's
      // (`profileForIdentifiers()`, #252), and the choice is checked exactly
      // as a named one is.
      if (!profile) {
        profile = core.checkProfile(FAMILY, core.profileForIdentifiers(FAMILY,
          identifiers.map(function (one) { return one.type; }),
          account.entry), account.entry);
        if (!profile.ok) {
          log.debug("Leaving the ACME new-order. Default profile refused.");
          return self.acmeProblem(ctx, 400, 'invalidProfile', 'STS-ACME-0044',
                                  String((profile.errors || [])[0]));
        }
        ctx.profile = profile.profile;
      }
      const rejected = [];
      identifiers.forEach(function (identifier) {
        const problem = self.ownershipProblem(resolved, identifier);
        if (problem) {
          rejected.push({ type: 'rejectedIdentifier', detail: problem,
                          identifier: identifier });
        }
      });
      if (rejected.length) {
        log.debug("Leaving the ACME new-order. Rejected identifiers.");
        return self.acmeProblem(ctx, 400, 'rejectedIdentifier', 'STS-ACME-0042',
                                rejected.length === 1 ? rejected[0].detail
                                  : rejected.length +
                                    ' identifiers are not the ' +
                                    core.entryLabel(resolved.entry) +
                                    '\'s to ask for.',
                                { subproblems: rejected });
      }
      const types = identifiers.map(function (one) { return one.type; });
      let needs = '';
      if ((profile.profile === 'tls-server' ||
           profile.profile === 'tls-server-client') &&
          types.indexOf('dns') < 0 && types.indexOf('ip') < 0) {
        needs = 'A ' + profile.profile +
                ' order names at least one dns or ip ' +
                'identifier registered on the entry.';
      } else if (profile.profile === 'email' && types.indexOf('email') < 0) {
        needs = 'An email order names the person\'s mail as an email ' +
                'identifier (RFC 8823).';
      } else if (profile.profile === 'smartcard-logon' &&
                 !(resolved.upn || resolved.mail)) {
        needs =
          'A smartcard-logon certificate carries a user principal name, ' +
                'and the ' + core.entryLabel(resolved.entry) + ' has neither ' +
                'userPrincipalName nor mail.';
      }
      if (needs) {
        log.debug("Leaving the ACME new-order. The profile needs more.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0045', needs);
      }
      let replaces = null;
      if (body.replaces !== undefined) {
        const certId = jws.parseCertId(body.replaces);
        const old = certId ? store.certificateByCertId(certId.certId) : null;
        if (!old || old.entry.kind !== account.entry.kind ||
            old.entry.id !== account.entry.id) {
          log.debug("Leaving the ACME new-order. Unknown replaces.");
          return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0047',
                                  'The "replaces" member does not name a ' +
                                  'certificate this account\'s entry was ' +
                                  'issued over ACME in this realm (RFC 9773 ' +
                                  'section 5).');
        }
        if (old.replacedBy) {
          log.debug("Leaving the ACME new-order. Already replaced.");
          return self.acmeProblem(ctx, 409, 'alreadyReplaced', 'STS-ACME-0049',
                                  'That certificate has already been ' +
                                  'replaced by another order (RFC 9773 ' +
                                  'section 5).');
        }
        replaces = certId.certId;
      }
      const lifetimeS = Number(config.value('acme.orderLifetimeS'));
      const nowMs = Date.now();
      const expires = new Date(nowMs + lifetimeS * 1000).toISOString();
      const validated = new Date(nowMs).toISOString();
      const authzIds = identifiers.map(function (identifier) {
        const wildcard = identifier.type === 'dns' &&
                         identifier.value.indexOf('*.') === 0;
        return store.createAuthorization({
          accountId: account.id,
          identifier: { type: identifier.type,
                        value: wildcard ? identifier.value.slice(2)
                                        : identifier.value },
          wildcard: wildcard,
          expires: expires,
          validated: validated,
          token: jws.b64u(stsCrypto.randomBytes(24))
        }).id;
      });
      const order = store.createOrder(account, {
        identifiers: identifiers,
        profile: profile.profile,
        authorizationIds: authzIds,
        expires: expires,
        replaces: replaces
      });
      self.record(ctx, { outcome: 'answered', status: HttpStatus.CREATED,
                         profile: profile.profile });
      log.debug("Leaving the ACME new-order. Created " + order.id + ".");
      return self.sendJson(ctx, 201, self.orderJson(ctx, order),
                           ctx.urls.order(order.id));
    }));

    app.post(PREFIX + '/order/:id', this.guarded('order', async function (ctx) {
      log.debug("Entering the ACME order.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      if (!signed || !self.requirePostAsGet(ctx, signed)) {
        log.debug("Leaving the ACME order. Refused.");
        return;
      }
      const order = self.ownedOrder(ctx, signed);
      if (!order) {
        log.debug("Leaving the ACME order. Refused.");
        return;
      }
      self.record(ctx,
                  { outcome: 'answered', status: HttpStatus.OK, profile: order
                    .profile });
      log.debug("Leaving the ACME order.");
      return self.sendJson(ctx, 200, self.orderJson(ctx, order),
                           ctx.urls.order(order.id));
    }));

    app.post(PREFIX + '/order/:id/finalize', this.guarded('finalize',
                                                          async function (ctx) {
      log.debug("Entering the ACME finalize.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      if (!signed) {
        log.debug("Leaving the ACME finalize. Refused.");
        return;
      }
      const order = self.ownedOrder(ctx, signed);
      if (!order) {
        log.debug("Leaving the ACME finalize. Refused.");
        return;
      }
      ctx.profile = order.profile;
      const checked = signed.payload === null
        ? jws.refusal('malformed', 400, 'STS-ACME-0025', 'A finalize request ' +
                      'carries a payload with a "csr".')
        : jws.checkPayload(signed.payload, jws.schemas.FINALIZE, 'finalize');
      if (!checked.ok) {
        log.debug("Leaving the ACME finalize. Bad payload.");
        return self.sendRefusal(ctx, checked, 'STS-ACME-0025');
      }
      const status = self.orderStatus(order);
      if (status !== 'ready') {
        log.debug("Leaving the ACME finalize. Not ready: " + status);
        return self.acmeProblem(ctx, 403, 'orderNotReady', 'STS-ACME-0050',
                                'The order is "' + status +
                                '", and only a "ready" order ' +
                                'is finalized (RFC 8555 section 7.4).');
      }
      const der = jws.decodeB64url(checked.value.csr, false);
      if (!der) {
        log.debug("Leaving the ACME finalize. CSR encoding.");
        return self.acmeProblem(ctx, 400, 'badCSR', 'STS-ACME-0051',
                                'The "csr" is not the base64url encoding of ' +
                                'a DER CertificationRequest.');
      }
      let csr = null;
      try {
        csr = await core.parseCsr(der, {});
      } catch (e) {
        log.debug("Caught in the ACME finalize: " + ((e && e.message) || e));
        csr = core.refuse('STS-ACME-0052', 400, 'The CSR could not be read.');
      }
      if (!csr.ok) {
        log.debug("Leaving the ACME finalize. CSR refused.");
        return self.coreRefusal(ctx, csr, 'STS-ACME-0052');
      }
      const mismatch = self.csrNamesProblem(csr, order, signed.account.entry);
      if (mismatch) {
        log.debug("Leaving the ACME finalize. CSR names.");
        return self.acmeProblem(ctx, 400, 'badCSR', 'STS-ACME-0053', mismatch);
      }
      // ---------------------------------------------------------------------
      // ONE FINALIZE PER ORDER, ACROSS THE CLUSTER (2026-09-14, #46 section 2).
      //
      // The "ready" check above and the "processing" write below are an await
      // apart (the CSR is parsed in between), and on several nodes the order
      // row reaches the others a moment after it is written. So two finalize
      // requests for one order — each signed with its own fresh nonce, so the
      // nonce does not join them — at two nodes, or racing on one, both saw
      // "ready" and both ISSUED: two certificates for one order, the second
      // recorded over the first. The order is CLAIMED here, once everything
      // that can refuse without side effects has run; a finalize that finds it
      // claimed is told the order is not ready, which is what it will read once
      // the other request's "processing" arrives. A refused issuance puts the
      // order back to "ready" below and gives the claim back, so the client may
      // finalize again.
      // ---------------------------------------------------------------------
      const lifetimeMs = new Date(order.expires).getTime() - Date.now();
      const finalizing = await claims.claim({
        scope: 'acme.finalize', value: order.id,
        ttlMs: Math.max(60 * 1000, (lifetimeMs || 0) + 60 * 1000) });
      if (!finalizing.ok && finalizing.reason === 'used') {
        log.debug("Leaving the ACME finalize. Being finalized elsewhere.");
        return self.acmeProblem(ctx, 403, 'orderNotReady', 'STS-ACME-0098',
                                'The order is already being finalized (RFC ' +
                                '8555 section 7.4). Poll the order.');
      }
      if (!finalizing.ok) {
        log.error(errorCodes.tag('STS-ACME-0099') +
                  'acme: an order could not ' +
                  'be claimed for finalize (' + finalizing.why + '); refused.');
        log.debug("Leaving the ACME finalize. The store.");
        return self.acmeProblem(ctx, 500, 'serverInternal', 'STS-ACME-0099',
                                'The server could not finalize the order ' +
                                'just now. Retry.');
      }
      // The last question before the certificate is made: the waits above are
      // long enough for the account to have been ended.
      const account = self.standing(ctx, signed.account);
      if (!account) {
        claims.release(finalizing.handle);
        log.debug("Leaving the ACME finalize. The account changed.");
        return;
      }
      const entry = account.entry;
      const requested = {
        uris: [core.entryUri(entry)],
        dns: order.identifiers.filter(function (one) {
          return one.type === 'dns';
        }).map(function (one) { return one.value; }),
        ips: order.identifiers.filter(function (one) {
          return one.type === 'ip';
        }).map(function (one) { return one.value; }),
        emails: order.identifiers.filter(function (one) {
          return one.type === 'email';
        }).map(function (one) { return one.value; }),
        upns: (csr.requested.upns || []).slice()
      };
      order.status = 'processing';
      store.saveOrder(order);
      let issued = null;
      try {
        issued = await core.issue({
          family: FAMILY,
          profile: order.profile,
          target: entry,
          principal: { kind: entry.kind, id: entry.id, admin: false,
                       hasEntry: true, via: 'acme', realm: realms.currentId() },
          publicKeyPem: csr.publicKeyPem,
          keyAlg: csr.keyAlg,
          requested: requested,
          keySource: 'client',
          // The request's id-aa-attestation values (#1955 P2): a YubiKey
          // PIV statement there is verified at issuance, as over EST and
          // SCEP (`common/piv_attestation.ts`).
          attestations: csr.attestations,
          via: 'acme'
        });
      } catch (e) {
        log.debug("Caught in the ACME finalize: " + ((e && e.message) || e));
        issued = core.refuse('STS-ACME-0054', 500,
                             'The certificate could not be issued.');
      }
      if (!issued.ok) {
        order.status = 'ready';
        store.saveOrder(order);
        claims.release(finalizing.handle);
        log.debug("Leaving the ACME finalize. Issuance refused.");
        return self.coreRefusal(ctx, issued, 'STS-ACME-0054');
      }
      const facts = jws.certificateFacts(jws.pemToDer(
        issued.record.certificatePem));
      const certId = facts && facts.aki
        ? jws.certIdOf(facts.aki, issued.record.serialHex) : '';
      const cert = store.recordCertificate({
        accountId: account.id,
        orderId: order.id,
        serialHex: issued.record.serialHex,
        entry: entry,
        profile: order.profile,
        notBefore: issued.record.notBefore,
        notAfter: issued.record.notAfter,
        certId: certId,
        replaces: order.replaces || null
      });
      if (order.replaces) {
        const old = store.certificateByCertId(order.replaces);
        if (old) {
          old.replacedBy = cert.id;
          store.saveCertificate(old);
        }
      }
      order.status = 'valid';
      order.certificateId = cert.id;
      store.saveOrder(order);
      self.record(ctx, { outcome: 'issued', status: HttpStatus.OK, profile:
                  order.profile,
                         serialHex: cert.serialHex });
      log.debug("Leaving the ACME finalize. Issued " + cert.serialHex + ".");
      return self.sendJson(ctx, 200, self.orderJson(ctx, order),
                           ctx.urls.order(order.id));
    }));

    app.post(PREFIX + '/authz/:id', this.guarded('authz', async function (ctx) {
      log.debug("Entering the ACME authorization.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      const authz = signed ? self.ownedAuthz(ctx, signed) : null;
      if (!authz) {
        log.debug("Leaving the ACME authorization. Refused.");
        return;
      }
      if (signed.payload !== null) {
        const checked = jws.checkPayload(signed.payload,
                                         jws.schemas.AUTHZ_UPDATE,
                                         'authorization');
        if (!checked.ok) {
          log.debug("Leaving the ACME authorization. Bad payload.");
          return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0055',
                                  'The only change a client may make to an ' +
                                  'authorization is {"status": ' +
                                  '"deactivated"} (RFC 8555 section 7.5.2).');
        }
        authz.status = 'deactivated';
        store.saveAuthorization(authz);
      }
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
      log.debug("Leaving the ACME authorization.");
      return self.sendJson(ctx, 200, self.authzJson(ctx, authz));
    }));

    app.post(PREFIX + '/challenge/:id',
             this.guarded('challenge', async function (ctx) {
      log.debug("Entering the ACME challenge.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      const authz = signed ? self.ownedAuthz(ctx, signed) : null;
      if (!authz) {
        log.debug("Leaving the ACME challenge. Refused.");
        return;
      }
      if (signed.payload !== null && Object.keys(signed.payload).length) {
        log.debug("Leaving the ACME challenge. Bad payload.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0056',
                                'A response to an ' + CHALLENGE_TYPE +
                                ' challenge is the empty ' +
                                'object {} (RFC 8555 section 7.5.1).');
      }
      ctx.res.append('Link', '<' + ctx.urls.authz(authz.id) + '>;rel="up"');
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
      log.debug("Leaving the ACME challenge.");
      return self.sendJson(ctx, 200, self.held('challenge',
                                               self.challengeJson(ctx, authz)));
    }));

    app.post(PREFIX + '/cert/:id', this.guarded('cert', async function (ctx) {
      log.debug("Entering the ACME certificate.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      if (!signed || !self.requirePostAsGet(ctx, signed)) {
        log.debug("Leaving the ACME certificate. Refused.");
        return;
      }
      const id = String(ctx.req.params.id);
      const cert = ID_PATTERN.test(id) ? store.getCertificate(id) : null;
      if (!cert) {
        log.debug("Leaving the ACME certificate. None.");
        return self.missingResource(ctx, 'certificate');
      }
      if (!self.sameAccount(ctx, signed, cert.accountId)) {
        log.debug("Leaving the ACME certificate. Not this account's.");
        return;
      }
      const held = core.enrolledOf(cert.entry).filter(function (one) {
        return core.normalSerial(one.serialHex) === core.normalSerial(
          cert.serialHex);
      })[0];
      if (!held || !held.certificatePem) {
        log.debug("Leaving the ACME certificate. Not on the entry.");
        return self.missingResource(ctx, 'certificate');
      }
      const chain = [held.certificatePem].concat((held.chainPem || [])
        .filter(function (pem) { return !self.isSelfSigned(pem); }));
      const body = chain.map(function (pem) {
        return String(pem).trim() + '\n';
      }).join('');
      self.record(ctx,
                  { outcome: 'answered', status: HttpStatus.OK, profile: cert
                    .profile,
                         serialHex: cert.serialHex });
      self.commonHeaders(ctx);
      // The media type exactly as RFC 8555 section 9.1 registers it: `type()`
      // on a text body would append a charset parameter the registration does
      // not have.
      ctx.res.set('Content-Type', 'application/pem-certificate-chain');
      ctx.res.status(HttpStatus.OK).send(Buffer.from(body, 'utf8'));
      log.debug("Leaving the ACME certificate.");
    }));

    // -------------------------------------------------------------------------
    // POST /enroll/acme/revoke-cert (section 7.6). Signed by the account whose
    // entry holds the certificate, or by the certificate's own key (`jwk` whose
    // SubjectPublicKeyInfo is the certificate's).
    // -------------------------------------------------------------------------
    app.post(PREFIX + '/revoke-cert', this.guarded('revoke-cert',
                                                   async function (ctx) {
      log.debug("Entering the ACME revoke-cert.");
      const signed = await self.authenticate(ctx, { key: 'either' });
      if (!signed) {
        log.debug("Leaving the ACME revoke-cert. Refused.");
        return;
      }
      const checked = signed.payload === null
        ? jws.refusal('malformed', 400, 'STS-ACME-0025',
                      'A revokeCert request ' +
                      'carries a payload with a "certificate".')
        : jws.checkPayload(signed.payload, jws.schemas.REVOKE, 'revokeCert');
      if (!checked.ok) {
        log.debug("Leaving the ACME revoke-cert. Bad payload.");
        return self.sendRefusal(ctx, checked, 'STS-ACME-0025');
      }
      const code = checked.value.reason === undefined ? 0 :
                   checked.value.reason;
      const reason = jws.REVOCATION_REASONS[code];
      if (!reason) {
        log.debug("Leaving the ACME revoke-cert. Reason refused.");
        return self.acmeProblem(ctx, 400, 'badRevocationReason',
                                'STS-ACME-0062',
                                'Reason code ' + code +
                                ' is not one this server ' +
                                'accepts from a subscriber. It accepts ' +
                                Object.keys(jws.REVOCATION_REASONS).join(', ') +
                                ' (RFC 5280 section 5.3.1).');
      }
      const der = jws.decodeB64url(checked.value.certificate, false);
      const facts = der ? jws.certificateFacts(der) : null;
      if (!facts) {
        log.debug("Leaving the ACME revoke-cert. Unreadable certificate.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0060', 'The ' +
                                '"certificate" is not the base64url encoding ' +
                                'of one DER certificate.');
      }
      const found = core.findEnrolled(facts.serialHex, FAMILY);
      const recorded = found ? jws.pemToDer(found.record.certificatePem) : null;
      if (!found || !recorded || !recorded.equals(facts.der)) {
        log.debug("Leaving the ACME revoke-cert. Not ours.");
        return self.acmeProblem(ctx, 404, 'malformed', 'STS-ACME-0061',
                                'That certificate was not issued over ACME ' +
                                'in this realm.');
      }
      ctx.target = core.entryUri(found.entry);
      let authorized = false;
      if (signed.account) {
        authorized = signed.account.entry.kind === found.entry.kind &&
                     signed.account.entry.id === found.entry.id &&
                     self.sameHolder(signed.account,
                       core.resolveEntry(found.entry.kind, found.entry.id));
      } else {
        const spki = jws.spkiOfJwk(signed.accountKey.jwk);
        authorized = !!spki && spki.equals(facts.spkiDer);
        ctx.principal = 'certificate-key';
      }
      if (!authorized) {
        log.debug("Leaving the ACME revoke-cert. Not authorized.");
        return self.acmeProblem(ctx, 403, 'unauthorized', 'STS-ACME-0063',
                                'The request is signed neither by an account ' +
                                'bound to the entry that holds this ' +
                                'certificate nor by the certificate\'s own ' +
                                'key.');
      }
      if (found.record.revoked) {
        log.debug("Leaving the ACME revoke-cert. Already revoked.");
        return self.acmeProblem(ctx, 400, 'alreadyRevoked', 'STS-ACME-0064',
                                'That certificate is already revoked.');
      }
      const done = await core.revokeEnrolled(found.record.serialHex, reason,
                                             ctx.principal || 'acme',
                                             { family: FAMILY });
      if (!done.ok) {
        log.debug("Leaving the ACME revoke-cert. The CA refused.");
        return self.coreRefusal(ctx, done, 'STS-ACME-0065');
      }
      self.record(ctx, { outcome: 'revoked', status: HttpStatus.OK,
                         serialHex: done.serialHex,
                         profile: found.record.profile });
      self.commonHeaders(ctx);
      ctx.res.status(HttpStatus.OK).end();
      log.debug("Leaving the ACME revoke-cert. Revoked " + done.serialHex +
                ".");
    }));

    // -------------------------------------------------------------------------
    // POST /enroll/acme/key-change (section 7.3.5).
    // -------------------------------------------------------------------------
    app.post(PREFIX + '/key-change',
             this.guarded('key-change', async function (ctx) {
      log.debug("Entering the ACME key-change.");
      const signed = await self.authenticate(ctx, { key: 'kid' });
      if (!signed) {
        log.debug("Leaving the ACME key-change. Refused.");
        return;
      }
      const account = signed.account;
      const inner = jws.parseFlattenedObject(signed.payload, 'inner JWS');
      if (!inner.ok) {
        log.debug("Leaving the ACME key-change. Inner JWS.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0070',
                                inner.detail);
      }
      const read = jws.parseProtectedHeader(inner);
      if (!read.ok) {
        log.debug("Leaving the ACME key-change. Inner header.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0070',
                                read.detail);
      }
      const header = read.header;
      if (header.jwk === undefined || header.kid !== undefined ||
          header.nonce !== undefined || header.url !== signed.header.url) {
        log.debug("Leaving the ACME key-change. Inner header rules.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0071',
                                'The inner JWS carries the new key as "jwk", ' +
                                'no "kid", no "nonce", and the same "url" as ' +
                                'the outer JWS (RFC 8555 section 7.3.5).');
      }
      const alg = jws.checkAlgorithm(header.alg);
      if (!alg.ok) {
        log.debug("Leaving the ACME key-change. Inner algorithm.");
        return self.sendRefusal(ctx, alg, 'STS-ACME-0015');
      }
      const newKey = jws.checkAccountKey(header.jwk, header.alg);
      if (!newKey.ok) {
        log.debug("Leaving the ACME key-change. New key.");
        return self.sendRefusal(ctx, newKey, 'STS-ACME-0021');
      }
      if (!jws.verifyFlattened(inner, newKey.jwk, header.alg).ok) {
        log.debug("Leaving the ACME key-change. Inner signature.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0070',
                                'The inner JWS is not signed by the new key ' +
                                'it carries.');
      }
      const innerPayload = jws.readPayload(inner);
      const checked = innerPayload.ok && innerPayload.value
        ? jws.checkPayload(innerPayload.value, jws.schemas.KEY_CHANGE_INNER,
                           'keyChange')
        : jws.refusal('malformed', 400, 'STS-ACME-0070', 'The inner JWS ' +
                      'payload is {"account", "oldKey"}.');
      if (!checked.ok) {
        log.debug("Leaving the ACME key-change. Inner payload.");
        return self.sendRefusal(ctx, checked, 'STS-ACME-0070');
      }
      if (checked.value.account !== signed.header.kid) {
        log.debug("Leaving the ACME key-change. account differs.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0071',
                                'The inner payload\'s "account" is not the ' +
                                'account that signed the outer JWS.');
      }
      let oldThumbprint = '';
      try {
        oldThumbprint = stsCrypto.jwkThumbprint(checked.value.oldKey);
      } catch (e) {
        log.debug("Caught in the ACME key-change: " + ((e && e.message) || e));
        oldThumbprint = '';
      }
      if (oldThumbprint !== account.thumbprint) {
        log.debug("Leaving the ACME key-change. oldKey differs.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0072',
                                'The inner payload\'s "oldKey" is not the ' +
                                'account\'s current key.');
      }
      if (newKey.thumbprint === account.thumbprint) {
        log.debug("Leaving the ACME key-change. Same key.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0074',
                                'The new key is the account\'s current key.');
      }
      if (!await self.lockNewKey(ctx, newKey.thumbprint)) {
        log.debug("Leaving the ACME key-change. The new key's lock.");
        return;
      }
      const holder = store.accountByThumbprint(newKey.thumbprint);
      if (holder) {
        ctx.res.set('Location', ctx.urls.account(holder.id));
        log.debug("Leaving the ACME key-change. Key already bound.");
        return self.acmeProblem(ctx, 409, 'malformed', 'STS-ACME-0073',
                                'The new key is already the key of another ' +
                                'account (RFC 8555 section 7.3.5).');
      }
      // ONE CHANGE PER KEY, ACROSS THE CLUSTER (#1590): a node that has not
      // heard of a change made at another would accept a second one signed by
      // the key the first replaced.
      const changing = await claims.claim({ scope: 'acme.key-change',
        value: [account.id, Number(account.keyGen) || 0, account.thumbprint]
          .join('|'), ttlMs: AcmeProperties.KEY_CHANGE_CLAIM_MS });
      if (!changing.ok && changing.reason === 'used') {
        log.debug("Leaving the ACME key-change. Changed elsewhere.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0072',
                                'The account\'s key is being replaced by ' +
                                'another request.');
      }
      if (!changing.ok) {
        log.error(errorCodes.tag('STS-ACME-0099') + 'acme: a key change ' +
                  'could not be claimed (' + changing.why + '); refused.');
        log.debug("Leaving the ACME key-change. The store.");
        return self.acmeProblem(ctx, 500, 'serverInternal', 'STS-ACME-0099',
                                'The server could not change the key just ' +
                                'now. Retry.');
      }
      // GIVEN BACK WHEN THE CHANGE IS ROLLED BACK, so the owner can try again,
      // and not when only its answer failed: a change that stands keeps the
      // claim until every node has heard of it.
      if (!writeScope.compensate(function () {
        return claims.release(changing.handle);
      })) {
        claims.releaseUnlessSucceeded(ctx.res, changing.handle);
      }
      if (!self.standing(ctx, account)) {
        claims.release(changing.handle);
        log.debug("Leaving the ACME key-change. The account changed.");
        return;
      }
      const rekeyed = store.rekeyAccount(account, newKey.jwk,
                                         newKey.thumbprint);
      core.moveEabBinding(account.eabKid, newKey.thumbprint);
      audit.record({
        category: 'protocol', action: 'enrollment.acme.account.key-change',
        protocol: 'ACME', outcome: 'success', actor: 'account:' + account.id,
        target: ctx.target || '',
        summary: 'an ACME account rolled over to a new key',
        detail: { account: account.id }
      });
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK });
      log.debug("Leaving the ACME key-change. Rekeyed.");
      return self.sendJson(ctx, 200, self.accountJson(ctx, rekeyed),
                           ctx.urls.account(account.id));
    }));

    app.get(PREFIX + '/renewal-info/:id',
            this.guarded('renewal-info', function (ctx) {
      log.debug("Entering the ACME renewal-info.");
      const certId = jws.parseCertId(ctx.req.params.id);
      if (!certId) {
        log.debug("Leaving the ACME renewal-info. Malformed certID.");
        return self.acmeProblem(ctx, 400, 'malformed', 'STS-ACME-0080', 'The ' +
                                'certificate identifier is base64url(AKI ' +
                                'keyIdentifier) "." base64url(serial) (RFC ' +
                                '9773 section 4.1).');
      }
      const cert = store.certificateByCertId(certId.certId);
      if (!cert) {
        log.debug("Leaving the ACME renewal-info. Unknown certificate.");
        return self.acmeProblem(ctx, 404, 'malformed', 'STS-ACME-0081', 'No ' +
                                'certificate issued over ACME in this realm ' +
                                'has that identifier.');
      }
      const held = core.enrolledOf(cert.entry).filter(function (one) {
        return core.normalSerial(one.serialHex) ===
               core.normalSerial(cert.serialHex);
      })[0];
      const nb = new Date(cert.notBefore).getTime();
      const na = new Date(cert.notAfter).getTime();
      let window = { start: new Date(nb + (na - nb) * 2 / 3).toISOString(),
                     end: new Date(na).toISOString() };
      if (held && held.revoked) {
        window = { start: new Date(Date.now() - 7200000).toISOString(),
                   end: new Date(Date.now() - 3600000).toISOString() };
      }
      ctx.res.set('Retry-After', String(RENEWAL_RETRY_AFTER_S));
      self.record(ctx, { outcome: 'answered', status: HttpStatus.OK,
                         serialHex: cert.serialHex });
      log.debug("Leaving the ACME renewal-info.");
      return self.sendJson(ctx, 200, self.held('renewal-info',
                                               { suggestedWindow: window }));
    }));

    app.use(PREFIX, this.methodNotAllowed.bind(this));
    log.debug("Leaving Acme.registerRoutes().");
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
const slot = new InstanceSlot<Acme>(
  'acme/acme',
  () => new Acme(Acme.defaultDeps()),
  null,
  log);

// ---------------------------------------------------------------------------
// A METHOD A RESOURCE DOES NOT ANSWER (section 6.3): 405 with `Allow`, as a
// problem document, rather than Express's `Cannot GET`. Each resource's path
// and methods are the model's `@operations` (#1579).
//
// **ONE MIDDLEWARE AFTER THE ROUTES AND NOT A ROUTE PER METHOD**, and the
// reason is `/admin/sts-metadata`: it reads the router, lists every method a
// route registers as an endpoint, and `tests/protocol/sts_metadata.js` asserts
// that no listed method is refused. A `GET` route whose only job is to refuse
// would be a listed method answering 405. A middleware registers no route, so
// the index lists what each resource answers and nothing else.
// ---------------------------------------------------------------------------
const ALLOWED_METHODS = EnrollmentModel.operations('acme')
  .map(function (op) {
    return { re: new RegExp('^' + op.path.replace(/:id/g, '[^/]+') + '$'),
             allow: op.methods.join(', ') };
  });

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// ---------------------------------------------------------------------------
// GET /enroll/acme/renewal-info/:id (RFC 9773 section 4). The suggested window
// is the last third of the validity; for a revoked certificate it is an hour
// in the past, which RFC 9773 section 4.2 tells a client means renew now.
// ---------------------------------------------------------------------------
const RENEWAL_RETRY_AFTER_S = AcmeProperties.RENEWAL_RETRY_AFTER_S;

log.info('The ACME server is registered at ' + PREFIX + '/directory (RFC ' +
         '8555, RFC 9773 renewal information, draft-ietf-acme-profiles), ' +
         'issuing from each realm\'s ACME Issuing CA with External Account ' +
         'Binding required.');

// The console's two pages. Required here so the family is one require in
// `common/protocol_stack.ts`; their routes are registered there, by
// `acme_admin`'s own `registerRoutes(app)`, right after this module's (#50,
// R1). Nothing depends on that order: they are /admin paths.
require('./acme_admin');

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The ACME server (RFC 8555) of each trust realm, at `/enroll/acme`.
 *
 * Exports `registerRoutes`, the class, the family's constants and facades
 * forwarding to the instance the composition root built.
 *
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  Acme: Acme,
  installInstance: (instance: Acme): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  FAMILY: FAMILY,
  PREFIX: PREFIX,
  CHALLENGE_TYPE: CHALLENGE_TYPE,
  IDENTIFIER_TYPES: IDENTIFIER_TYPES,
  PROFILE_DESCRIPTIONS: PROFILE_DESCRIPTIONS,
  urlsFor: slot.forward('urlsFor'),
  csrNamesProblem: slot.forward('csrNamesProblem'),
  orderStatus: slot.forward('orderStatus')
};
