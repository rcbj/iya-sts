// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authzen_caller.ts
//
// ===========================================================================
// WHO IS ASKING, WHETHER THEY MAY, AND ABOUT WHICH APPLICATION (#563, phase
// 2, #1161).
//
// AuthZEN 1.0 leaves authenticating the PEP to the deployment (section 11.2)
// and asks only that a failure be a 401 that SHOULD carry WWW-Authenticate
// (section 11.3). So everything here is this service's, and it is three
// questions asked in this order, each by the module that owns the answer:
//
//   1. WHO. `authzen.callerAuthentication`, per realm:
//        mtls          (THE DEFAULT, rcbj 2026-10-29) a client certificate
//                      this service VERIFIES, resolved to the directory
//                      entry storing it — `xacml/xacml.ts`'s
//                      `callerIdentity()`, the four links' first two, so one
//                      certificate names one entry on every surface;
//        bearer        an OAuth 2.0 access token from client_credentials,
//                      audienced to this realm's /access/v1 and carrying
//                      `authzen:evaluate`; the caller is the CLIENT;
//        mtls+bearer   both, and the token must be bound to the very
//                      certificate presented (RFC 8705's x5t#S256), so the
//                      two credentials name one party rather than two.
//      Checked in EVERY mode: a decision endpoint anybody can drive maps the
//      policy one question at a time.
//   2. MAY THEY. The roles that caller holds now, and the access-control
//      policy on resource `authzen-api` with AUTHZEN_PEPS required — the
//      four links' last two, `common/access_gate.ts`. A role, not an `if`,
//      so `/admin/xacml/decide` reproduces the answer.
//   3. ABOUT WHICH APPLICATION (decision 1). The REALM is AuthZEN's tenant,
//      set by the path prefix, and the caller is looked up in that realm's
//      directory, so another realm's caller is nobody here. Inside the realm
//      the scope is an administrator's: `stsAuthzenApplication` on a person's
//      or service account's entry, `appAuthzenApplication` on an
//      application's — and an OAuth caller's own application is always in
//      it. An mTLS application is still kind 'entry' (the certificate names
//      a DN); scopeOf reads appAuthzenApplication when the entry has
//      appIdentifier (#1202). `context.application` must be in the set
//      (403 otherwise); with none named and exactly one in the set, that
//      one.
//
// **AND A REMOTE PEP'S TOKEN UNDER EVERY DOOR (#1827's follow-up, rcbj's
// decision 3 on the PEP token plan, 2026-11-16).** The edge PDP of a remote
// PEP forwards a fine-grained evaluation here as itself (#564 P7). It did
// that on its client certificate, which `mtls` admits; on the plan's token
// it presents a DPoP-bound access token from `sts-remote-pep`, audienced to
// this realm's /access/v1 and carrying `authzen:evaluate`, and that is
// accepted whatever `authzen.callerAuthentication` says — `mtls` included —
// because it is the same caller on a different credential. It is read by
// `xacml/pep_token.ts`, the PEP door's own reading, and the caller it names
// is the PEP's ENTRY, exactly the caller its certificate named: the
// policy's AUTHZEN_PEPS and the entry's `stsAuthzenApplication` scope it
// as before, and it must hold REMOTE_PEPS as well, so the token of the
// client every PEP shares is no way for anybody else in AUTHZEN_PEPS to
// arrive. `xacml.pepAuthentication` set to `certificate` refuses it here
// as at the PEP door. AUTHZEN_PEPS is widened for nobody.
//
// **AND A BOUND EMBEDDED PEP IS SCOPED BY ITS BINDING (#2026, rcbj's D3 (a)
// on #1206).** A PEP embedded in an application through an authentication
// library, in `central` mode, asks this endpoint for every decision on its
// own `authzen:evaluate` token. Its entry's `stsPepApplication` (#2025)
// names the one application it is embedded in, and THE BINDING IMPLIES THE
// SCOPE: such a caller is admitted as if it held AUTHZEN_PEPS (`rolesOf()`
// adds the role, so the access-control policy still decides, and
// `/admin/xacml/decide` reproduces it) with that application and no other as
// its scope (`scopeOf()`), so a `context.application` naming another is
// refused 403 STS-AUTHZEN-0025 as any scoped caller's is. No second group
// or attribute to keep in step with the binding. Only on the PEP's token:
// the binding is read for the entry `pep_token.ts` named, which holds
// REMOTE_PEPS. A PEP that is bound and ALSO in AUTHZEN_PEPS with a wider
// `stsAuthzenApplication` is narrowed to its binding: the binding says what
// it is.
//
// **THE SELF-REGISTERED `ou=peps` ROW IS NOT CONSULTED.** A remote PEP's
// registration is visibility and a nudge, never a permission
// (`xacml/xacml_pep_registry.ts`), and it would be the first thing a caller
// could write that decided what it may ask.
//
// **NOTHING LEARNT HERE REACHES THE QUESTION'S SUBJECT.** The caller and its
// application go into the request as TRUSTED facts in the environment
// (`urn:sts:xacml:authzen:caller`, `:application`); the subject the decision
// is ABOUT is the request's `subject`, exactly as on `POST /xacml/pdp`.
// ===========================================================================

import helpers = require('../common/helpers');
import Classes = require('../common/domain_classes');
import authzenModel = require('./authzen_model');
import HttpStatus = require('../common/http_status');

const { log } = helpers;

type Req = import('express').Request;
type Res = import('express').Response;

// The role `/access/v1` requires. Named once, for `xacml.ts`'s reason: a
// rename in `roles.js` is one line to follow here.
const AUTHZEN_ROLE = 'AUTHZEN_PEPS';

// The scope a token must carry. AuthZEN defines none.
const AUTHZEN_SCOPE = 'authzen:evaluate';

// The role a remote PEP's token must name an entry holding (#1827's
// follow-up), `xacml.ts`'s REMOTE_PEP_ROLE.
const REMOTE_PEP_ROLE = 'REMOTE_PEPS';

// The three doors.
const DOORS = Object.freeze(['mtls', 'bearer', 'mtls+bearer']);

// Who is asking, once authenticated.
interface Caller {
  // `entry` for a certificate's directory entry, `application` for a
  // client's own token.
  kind: string;
  // The trusted fact: an entry's DN, or the client_id.
  name: string;
  door: string;
  // The application entry an `application` caller is, and the client_id.
  identifier: string;
  clientId: string;
  roles: string[];
  // The bearer door's verified access token's issuer and its RFC 8693
  // `act` chain, when it has one (#1204, the ACTOR companion's section
  // 3.2: what the caller's credential authorizes). Absent at mTLS.
  iss?: string;
  act?: any;
  // The application a bound embedded PEP's entry names (#2026): its whole
  // scope, and the reason it is admitted as an AUTHZEN_PEPS holder.
  embeddedIn?: string;
}

// What `applicationOf()` answers.
interface Scoped {
  application?: string;
  status?: number;
  code?: string;
  message?: string;
}

interface CallerDeps {
  log: typeof log;
  config: any;
  errorCodes: any;
  realms: any;
  roles: any;
  accessGate: any;
  applications: any;
  helpers: any;
  mtls: any;
  pip: any;
  // Loaded when a token arrives, never at load: the OAuth libraries.
  loadOAuth(): any;
  // `xacml/xacml.ts`'s surface, for the certificate reading.
  loadXacml(): any;
  // Loaded when a remote PEP pulls the edge caller list (#1189), never at
  // load: the AuthZEN tab's directory reading (the group's members), the
  // TLS client certificates this realm issued, and the directory codec's
  // one reading of a stored `userCertificate` value.
  loadAdmin(): any;
  loadCertificates(): any;
  loadCodec(): any;
  // `xacml/pep_token.ts`, a remote PEP's token (#1827's follow-up), built
  // when a token arrives.
  loadPepToken(): any;
  // The SHA-256 of a certificate's DER, lower-case hex: the spelling the
  // door's index keys a stored certificate by.
  sha256Hex(der: Buffer): string;
  // The application a remote PEP's entry is bound to (#2026,
  // `xacml/xacml_pep_binding.ts`), by username; '' for none. Optional, so a
  // test's own deps that predate it answer none.
  boundApplication?(username: string): string;
}

// What `admission()` answers.
interface Admission {
  allowed: boolean;
  why: string;
}

// The most group members, and the most certificates of one caller, the
// edge caller list reads (#1189). Bounds, because the list is built per
// pull; past either the list is CUT and says so, which leaves an edge
// narrower than the service and never wider.
import AuthzenProperties = require('./properties');
const EDGE_MAX_MEMBERS = AuthzenProperties.EDGE_MAX_MEMBERS;
const EDGE_MAX_CERTIFICATES = AuthzenProperties.EDGE_MAX_CERTIFICATES;

// The two endpoints an edge PDP serves, whose paths the access-control
// policy is asked about for each caller — the path a request to the
// service itself would carry, so a policy that tells the single endpoint
// from the batch decides the edge's list the same way.
const EDGE_ENDPOINTS = Object.freeze([
  { name: 'evaluation', path: '/access/v1/evaluation' },
  { name: 'evaluations', path: '/access/v1/evaluations' }
]);

/**
 * The AuthZEN caller: its authentication, the access-control policy's
 * answer about it, and its application scope.
 */
class AuthzenCaller {
  /**
   * Builds the caller checks over their dependencies.
   *
   * @param deps - the logger, settings, error codes, realms, roles, the
   *   access gate, the application registry, helpers, mutual TLS, the PIP,
   *   and lazy loaders for the OAuth libraries and the XACML surface
   */
  constructor(private readonly deps: CallerDeps) {
    deps.log.debug("Entering AuthzenCaller.constructor().");
    deps.log.debug("Leaving AuthzenCaller.constructor().");
  }

  /**
   * The dependencies built from the real modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): CallerDeps {
    log.debug("Entering AuthzenCaller.defaultDeps().");
    log.debug("Leaving AuthzenCaller.defaultDeps().");
    return {
      log: log,
      config: require('../common/config'),
      errorCodes: require('../common/error_codes'),
      realms: require('../common/realms'),
      roles: require('../common/roles'),
      accessGate: require('../common/access_gate'),
      applications: require('../common/applications'),
      helpers: helpers,
      mtls: require('../oauth-oidc/mtls'),
      pip: require('../xacml/xacml_pip'),
      loadOAuth: function (): any {
        log.debug("Entering loadOAuth().");
        log.debug("Leaving loadOAuth().");
        return {
          jwt: require('../oauth-oidc/jwt_access_token'),
          opaque: require('../oauth-oidc/opaque_access_token'),
          dpop: require('../oauth-oidc/dpop'),
          sender: require('../oauth-oidc/sender_constraints'),
          stats: require('../common/admin_stats'),
          scopes: require('../common/scope_policy')
        };
      },
      loadXacml: function (): any {
        log.debug("Entering loadXacml().");
        log.debug("Leaving loadXacml().");
        return require('../xacml/xacml');
      },
      loadAdmin: function (): any {
        log.debug("Entering loadAdmin().");
        log.debug("Leaving loadAdmin().");
        return require('./authzen_admin');
      },
      loadCertificates: function (): any {
        log.debug("Entering loadCertificates().");
        log.debug("Leaving loadCertificates().");
        return require('../common/tls_client_certificates');
      },
      loadCodec: function (): any {
        log.debug("Entering loadCodec().");
        log.debug("Leaving loadCodec().");
        return require('../persistence/directory_codec');
      },
      loadPepToken: function (): any {
        log.debug("Entering loadPepToken().");
        const PepToken = require('../xacml/pep_token');
        log.debug("Leaving loadPepToken().");
        return new PepToken(PepToken.defaultDeps());
      },
      sha256Hex: function (der: Buffer): string {
        log.debug("Entering sha256Hex().");
        log.debug("Leaving sha256Hex().");
        return String(require('../common/crypto').digest('sha256', der,
                                                         'hex'));
      },
      boundApplication: function (username: string): string {
        log.debug("Entering boundApplication().");
        const bound = String(require('../xacml/xacml_pep_binding').shared()
          .of(username) || '');
        log.debug("Leaving boundApplication(). " + bound);
        return bound;
      }
    };
  }

  /**
   * The realm's door: `authzen.callerAuthentication`, mtls unless it says
   * otherwise.
   *
   * @returns mtls, bearer or mtls+bearer
   */
  door(): string {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenCaller.door().");
    const asked = String(config.value('authzen.callerAuthentication') || '');
    log.debug("Leaving AuthzenCaller.door(). " + asked);
    return DOORS.indexOf(asked) >= 0 ? asked : 'mtls';
  }

  /**
   * The realm's issuer, which a Bearer challenge names.
   *
   * @param req - the request
   * @returns the base URL of this realm
   */
  issuerOf(req: Req): string {
    const { log, helpers } = this.deps;
    log.debug("Entering AuthzenCaller.issuerOf().");
    log.debug("Leaving AuthzenCaller.issuerOf().");
    return String(helpers.baseUrlOf(req) || '');
  }

  /**
   * Writes an AuthZEN error: the status and a message, as
   * `{ error: { status, message } }` — the shape a batch item's
   * `context.error` takes, so a PEP reads one shape either way.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param message - what the caller is told
   */
  // error-code: none — the helper's definition, not a call to it.
  static send(res: Res, status: number, message: string): void {
    log.debug("Entering AuthzenCaller.send(). " + status);
    res.status(status).type('application/json').set('Cache-Control', 'no-store')
       .send(JSON.stringify(authzenModel.held('error',
         { error: { status: status, message: message } }, 'AuthZEN'),
                            null, 2));
    log.debug("Leaving AuthzenCaller.send().");
  }

  // A 401, with a Bearer challenge wherever a token is a door (section
  // 11.3's SHOULD); a door of certificates alone has no scheme to name.
  // error-code: none — the helper's definition; each caller passes its code.
  private unauthenticated(req: Req, res: Res, code: string, error: string,
                          message: string): null {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenCaller.unauthenticated(). " + code);
    if (self.door() !== 'mtls') {
      res.set('WWW-Authenticate', 'Bearer realm="' +
              self.issuerOf(req).replace(/"/g, '') + '"' +
              (error ? ', error="' + error + '"' : ''));
    }
    errorCodes.mark(res, code);
    // error-code: none — marked on the line above with the caller's code.
    AuthzenCaller.send(res, HttpStatus.UNAUTHORIZED, message);
    log.debug("Leaving AuthzenCaller.unauthenticated().");
    return null;
  }

  // A 403.
  private forbidden(res: Res, code: string, message: string): null {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenCaller.forbidden(). " + code);
    errorCodes.mark(res, code);
    // error-code: none — marked on the line above with the caller's code.
    AuthzenCaller.send(res, HttpStatus.FORBIDDEN, message);
    log.debug("Leaving AuthzenCaller.forbidden().");
    return null;
  }

  /**
   * Authenticates the caller by the realm's door, answering 401 (or 403
   * for a token that is valid and not for this) when it cannot.
   *
   * @param req - the request
   * @param res - the response, written on a refusal
   * @returns the caller, or null when a refusal was written
   */
  authenticate(req: Req, res: Res): Caller | null {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenCaller.authenticate().");
    const door = self.door();
    let caller: Caller | null = null;
    // A REMOTE PEP'S TOKEN, UNDER EVERY DOOR (#1827's follow-up): the
    // header's paragraph. Asked first, because under `mtls` the token would
    // otherwise never be read.
    const pepToken = self.deps.loadPepToken();
    if (pepToken.isPepToken(req)) {
      caller = self.byPepToken(req, res, pepToken);
      log.debug("Leaving AuthzenCaller.authenticate(). A remote PEP's " +
                "token: " + (caller ? caller.name : 'refused.'));
      return caller;
    }
    if (door === 'mtls') {
      caller = self.byCertificate(req, res);
    } else {
      const certificate = door === 'mtls+bearer'
        ? self.byCertificate(req, res) : null;
      if (door === 'mtls+bearer' && !certificate) {
        log.debug("Leaving AuthzenCaller.authenticate(). No certificate.");
        return null;
      }
      caller = self.byToken(req, res, door === 'mtls+bearer');
    }
    if (caller) {
      caller.door = door;
    }
    log.debug("Leaving AuthzenCaller.authenticate(). " +
              (caller ? caller.kind + ' ' + caller.name : 'Refused.'));
    return caller;
  }

  // THE REMOTE PEP'S TOKEN (#1827's follow-up): `pep_token.ts`'s reading for
  // /access/v1, then REMOTE_PEPS on the entry it names. A 401 carries RFC
  // 9449's DPoP challenge, and a fresh nonce where the proof wanted one.
  private byPepToken(req: Req, res: Res, pepToken: any): Caller | null {
    const self = this;
    const { log, config, roles } = this.deps;
    log.debug("Entering AuthzenCaller.byPepToken().");
    const challenge = function (error: string, nonce: boolean): void {
      log.debug("Entering challenge().");
      if (nonce) {
        res.set('DPoP-Nonce', self.deps.loadOAuth().dpop.issueNonce());
      }
      res.set('WWW-Authenticate', 'DPoP error="' + error + '"' +
              (error === 'insufficient_scope'
                ? ', scope="' + AUTHZEN_SCOPE + '"' : '') +
              ', algs="ES256 RS256"');
      log.debug("Leaving challenge().");
    };
    if (String(config.value('xacml.pepAuthentication') || '') ===
        'certificate') {
      challenge('invalid_token', false);
      log.debug("Leaving AuthzenCaller.byPepToken(). The setting refuses " +
                "a token.");
      return self.pepUnauthenticated(res, 'STS-AUTHZEN-0121',
        'This realm accepts a remote PEP only by its client certificate ' +
        '(xacml.pepAuthentication is certificate), and this request ' +
        'carried a remote PEP\'s access token.');
    }
    const read = pepToken.verify(req, { path: '/access/v1',
                                        scope: AUTHZEN_SCOPE });
    if (!read.ok && read.reason === 'scope') {
      challenge('insufficient_scope', false);
      log.debug("Leaving AuthzenCaller.byPepToken(). No authzen:evaluate.");
      return self.forbidden(res, 'STS-AUTHZEN-0119', read.description);
    }
    if (!read.ok && read.reason === 'subject') {
      challenge('invalid_token', false);
      log.debug("Leaving AuthzenCaller.byPepToken(). Names nobody.");
      return self.pepUnauthenticated(res, 'STS-AUTHZEN-0120',
                                  read.description);
    }
    if (!read.ok) {
      challenge(read.needNonce ? 'use_dpop_nonce' : 'invalid_token',
                !!read.needNonce);
      log.info('authzen: a remote PEP\'s access token was refused (' +
               read.reason + (read.proofCode ? ', ' + read.proofCode : '') +
               '): ' + read.description);
      log.debug("Leaving AuthzenCaller.byPepToken(). Refused.");
      return self.pepUnauthenticated(res, 'STS-AUTHZEN-0118',
                                  read.description);
    }
    const held = roles.rolesOf({ kind: 'user', name: read.dn,
                                 authenticated: true }) || [];
    if (held.indexOf(REMOTE_PEP_ROLE) < 0) {
      log.debug("Leaving AuthzenCaller.byPepToken(). Not a remote PEP.");
      return self.forbidden(res, 'STS-AUTHZEN-0120', 'That access token ' +
        'was issued through sts-remote-pep to "' + read.username + '", ' +
        'which is not a remote PEP: it is not in the group ' +
        'roles.remotePepGroup names (REMOTE_PEPS).');
    }
    // A BOUND EMBEDDED PEP (#2026): the header's paragraph.
    const bound = typeof self.deps.boundApplication === 'function'
      ? String(self.deps.boundApplication(String(read.username || '')) || '')
      : '';
    log.debug("Leaving AuthzenCaller.byPepToken(). " + read.dn +
              (bound ? ' (embedded in ' + bound + ')' : ''));
    const caller: Caller = { kind: 'entry', name: String(read.dn),
                             door: 'pep-token', identifier: '', clientId: '',
                             roles: [] };
    if (bound) {
      caller.embeddedIn = bound;
    }
    return caller;
  }

  // A 401 for a remote PEP's token, whose DPoP challenge `byPepToken()`
  // has already set: `unauthenticated()` would replace it with a Bearer one.
  private pepUnauthenticated(res: Res, code: string, message: string): null {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenCaller.pepUnauthenticated(). " + code);
    errorCodes.mark(res, code);
    // error-code: none — marked on the line above with the caller's code.
    AuthzenCaller.send(res, HttpStatus.UNAUTHORIZED, message);
    log.debug("Leaving AuthzenCaller.pepUnauthenticated().");
    return null;
  }

  // THE CERTIFICATE DOOR: links 1 and 2, read by the XACML surface's own
  // `callerIdentity()`.
  private byCertificate(req: Req, res: Res): Caller | null {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenCaller.byCertificate().");
    const identity = self.deps.loadXacml().callerIdentity(req);
    if (!identity.authenticated) {
      log.debug("Leaving AuthzenCaller.byCertificate(). None.");
      return self.unauthenticated(req, res, 'STS-AUTHZEN-0015', '',
        'This AuthZEN API authenticates its caller by a client certificate ' +
        '(authzen.callerAuthentication is ' + self.door() + '), and none ' +
        'was presented.');
    }
    if (!identity.verified) {
      log.debug("Leaving AuthzenCaller.byCertificate(). Did not verify.");
      const code = identity.revocationRefused
        ? (errorCodes.codeOf(identity.revocation) || 'STS-PKI-0118')
        : 'STS-AUTHZEN-0016';
      return self.unauthenticated(req, res, code, '',
        'The client certificate did not verify against this service\'s ' +
        'client truststore: ' + String(identity.why || '').slice(0, 300));
    }
    if (identity.unmapped || !identity.dn) {
      log.debug("Leaving AuthzenCaller.byCertificate(). Names nobody.");
      const code = identity.unmapped === 'ACCOUNT_BLOCKED'
        ? 'STS-AUTHZEN-0173' : 'STS-AUTHZEN-0017';
      return self.unauthenticated(req, res, code, '',
        'The client certificate verified and names no entry in this ' +
        'realm: ' + String(identity.why || 'it resolves to nobody') + '.');
    }
    log.debug("Leaving AuthzenCaller.byCertificate(). " + identity.dn);
    return { kind: 'entry', name: String(identity.dn), door: 'mtls',
             identifier: '', clientId: '', roles: [] };
  }

  // THE TOKEN DOOR: an access token this realm issued, to a client, for
  // this API. Read as `report/report_api.ts` reads its own, less the
  // person: an AuthZEN caller on this door is the client itself.
  private byToken(req: Req, res: Res, bound: boolean): Caller | null {
    const self = this;
    const { log, helpers, mtls, applications } = this.deps;
    log.debug("Entering AuthzenCaller.byToken().");
    const presented = AuthzenCaller.presented(req);
    if (!presented.token) {
      log.debug("Leaving AuthzenCaller.byToken(). None.");
      return self.unauthenticated(req, res, 'STS-AUTHZEN-0018', '',
        'This AuthZEN API takes an OAuth 2.0 access token from ' +
        'client_credentials, audienced to this realm\'s /access/v1 and ' +
        'carrying authzen:evaluate, sent as Authorization: Bearer (or ' +
        'DPoP).');
    }
    const oauth = self.deps.loadOAuth();
    let claims: any = null;
    let opaque = false;
    try {
      claims = helpers.verifyOwnJws(presented.token);
    } catch (e) {
      log.debug("Caught in AuthzenCaller.byToken(): " +
                ((e && e.message) || e));
      claims = null;
    }
    if (!claims && presented.token.indexOf('.') < 0) {
      const found = oauth.opaque.lookup(presented.token);
      if (found && found.kind === 'active') {
        claims = found.claims;
        opaque = true;
      } else if (found && found.kind === 'unknown' &&
                 oauth.opaque.issuesOpaque()) {
        const limited = oauth.opaque.noteMiss(req);
        if (limited) {
          res.set('Retry-After', String(limited.retryAfterS));
          self.deps.errorCodes.mark(res, 'STS-OAUTH-0983');
          AuthzenCaller.send(res, HttpStatus.TOO_MANY_REQUESTS,
                             'Too many attempts. Wait ' +
                             limited.retryAfterS + ' seconds and try again.');
          log.debug("Leaving AuthzenCaller.byToken(). Too many handles.");
          return null;
        }
      }
    }
    const invalid = function (why: string): null {
      log.debug("Entering invalid().");
      log.debug("Leaving invalid().");
      return self.unauthenticated(req, res, 'STS-AUTHZEN-0019',
                                  'invalid_token', why);
    };
    if (!claims) {
      log.debug("Leaving AuthzenCaller.byToken(). Does not verify.");
      return invalid('That access token was not issued by this realm, or ' +
                     'its signature does not verify.');
    }
    const now = Math.floor(Date.now() / 1000);
    if (claims.exp && Number(claims.exp) <= now) {
      log.debug("Leaving AuthzenCaller.byToken(). Expired.");
      return invalid('That access token has expired.');
    }
    if (!opaque && !oauth.jwt.isAccessTokenType(
        oauth.jwt.typOf(presented.token))) {
      log.debug("Leaving AuthzenCaller.byToken(). Not an access token.");
      return invalid('That token is not an access token.');
    }
    const base = self.issuerOf(req);
    if (!oauth.jwt.isHostedIssuer(claims.iss, base)) {
      log.debug("Leaving AuthzenCaller.byToken(). Another issuer.");
      return invalid('That access token was issued by another ' +
                     'authorization server.');
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud
      : (claims.aud === undefined || claims.aud === null ? [] : [claims.aud]);
    if (!AuthzenCaller.audienceOk(audiences, base)) {
      log.debug("Leaving AuthzenCaller.byToken(). Another audience.");
      return self.unauthenticated(req, res, 'STS-AUTHZEN-0020',
        'invalid_token', 'That access token is not for this API: its ' +
        'audience must be this realm\'s /access/v1.');
    }
    const clientId = String(claims.client_id || '');
    if (claims.jti && oauth.stats.isRevoked(String(claims.jti))) {
      log.debug("Leaving AuthzenCaller.byToken(). Revoked.");
      return invalid('That access token has been revoked.');
    }
    // A token whose client's tokens ended (#3426), the question every
    // resource server asks (`dpop.endedTokenCode()`).
    const endedCode = oauth.dpop.endedTokenCode(claims);
    if (endedCode) {
      log.debug("Leaving AuthzenCaller.byToken(). Its client's tokens ended.");
      // error-code: none — unauthenticated() marks endedCode, the slot's code
      return self.unauthenticated(req, res, endedCode, 'invalid_token',
        'That access token was issued to a client whose registration was ' +
        'withdrawn or whose entry was deleted since, or that is not ' +
        'registered.');
    }
    const problem = mtls.checkBinding(claims, req, true);
    if (problem) {
      log.debug("Leaving AuthzenCaller.byToken(). Certificate binding.");
      return invalid(String(problem.description || 'The token is bound to ' +
                            'a certificate that was not presented.'));
    }
    const jkt = oauth.dpop.jktOf(claims);
    let proofOk = false;
    if (jkt) {
      if (presented.scheme !== 'dpop') {
        log.debug("Leaving AuthzenCaller.byToken(). Sent as Bearer.");
        return invalid('That access token is DPoP-bound, so it must be ' +
                       'sent as DPoP.');
      }
      const checked = oauth.dpop.verifyProof(req.headers.dpop, {
        htm: req.method, htu: oauth.dpop.htuOf(req),
        accessToken: presented.token, expectedJkt: jkt, req: req });
      if (!checked.ok) {
        if (checked.needNonce) {
          res.set('DPoP-Nonce', oauth.dpop.issueNonce());
        }
        log.debug("Leaving AuthzenCaller.byToken(). DPoP proof refused.");
        return invalid(String(checked.description || 'The DPoP proof was ' +
                              'refused.'));
      }
      proofOk = true;
    }
    let entry: any = {};
    try {
      entry = applications.clientConfigOf(clientId) || {};
    } catch (e) {
      log.debug("Caught in AuthzenCaller.byToken(): " +
                ((e && e.message) || e));
      entry = {};
    }
    const thumb = mtls.boundThumbprintOf(claims);
    const required = oauth.sender.accessTokenRefusal({
      where: 'the AuthZEN API',
      clientBound: oauth.sender.dpopBoundPublicClient(clientId,
        entry.token_endpoint_auth_method),
      boundJkt: jkt, proofOk: proofOk, boundThumbprint: thumb,
      certificate: !!mtls.peerCertificate(req),
      // RFC 8705 section 3 binds a token to a certificate, not to a CA: this is
      // the match alone. The requirement below is what asks for a chain.
      certificateMatches: !!thumb && mtls.presentedThumbprint(req) === thumb,
      mtlsAvailable: mtls.available()
    });
    if (required) {
      log.debug("Leaving AuthzenCaller.byToken(). Sender constraint.");
      return invalid(String(required.description || 'The token\'s sender ' +
                            'constraint was not met.'));
    }
    // `.verified` (#1360): the object is always truthy, so a self-signed
    // certificate satisfied "bound to a verified certificate" until then.
    if (bound && !(thumb && mtls.peerVerified(req).verified &&
                   mtls.presentedThumbprint(req) === thumb)) {
      log.debug("Leaving AuthzenCaller.byToken(). Not bound to the " +
                "certificate presented.");
      return self.unauthenticated(req, res, 'STS-AUTHZEN-0023',
        'invalid_token', 'authzen.callerAuthentication is mtls+bearer, so ' +
        'the access token must be bound to the client certificate ' +
        'presented (RFC 8705, cnf x5t#S256), and this one is not.');
    }
    // THE CLIENT, NOT A PERSON. A client_credentials token's `sub` is its
    // client_id, or `urn:sts:client:<id>` in RFC 9700 mode
    // (`oauth2.ts`'s tokenGrant); anything else is a person's token, and a
    // person is not an enforcement point.
    const sub = String(claims.sub || '');
    if (!clientId || (sub !== clientId && sub !== 'urn:sts:client:' +
                      clientId)) {
      log.debug("Leaving AuthzenCaller.byToken(). A person's token.");
      return self.forbidden(res, 'STS-AUTHZEN-0022',
        'That access token was issued to a person. An AuthZEN caller is ' +
        'the client itself, on client_credentials.');
    }
    const carried = String(claims.scope || '').split(/\s+/).filter(Boolean);
    if (carried.indexOf(AUTHZEN_SCOPE) < 0 ||
        !oauth.scopes.declares(clientId, AUTHZEN_SCOPE)) {
      log.debug("Leaving AuthzenCaller.byToken(). No authzen:evaluate.");
      res.set('WWW-Authenticate', 'Bearer realm="' +
              base.replace(/"/g, '') + '", error="insufficient_scope", ' +
              'scope="' + AUTHZEN_SCOPE + '"');
      return self.forbidden(res, 'STS-AUTHZEN-0021',
        'That access token does not carry authzen:evaluate, or its client ' +
        'no longer holds a delegated permission grant of ' +
        'urn:sts:authzen-api:authzen:evaluate on sts-authzen-api.');
    }
    const registered = applications.forClientId(clientId);
    log.debug("Leaving AuthzenCaller.byToken(). " + clientId);
    const out: Caller = {
      kind: 'application', name: clientId, door: 'bearer',
      identifier: registered ? String(registered.identifier) : '',
      clientId: clientId, roles: [], iss: String(claims.iss || '') };
    if (claims.act && typeof claims.act === 'object' &&
        !Array.isArray(claims.act)) {
      out.act = claims.act;
    }
    return out;
  }

  /**
   * The token a request presents, and the scheme it was sent under.
   *
   * @param req - the request
   * @returns `{ token, scheme }`, both '' when there is none
   */
  static presented(req: Req): { token: string; scheme: string } {
    log.debug("Entering AuthzenCaller.presented().");
    const header = String(req.headers.authorization || '');
    const matched = /^(Bearer|DPoP)\s+([A-Za-z0-9\-._~+/]+=*)\s*$/i
      .exec(header);
    log.debug("Leaving AuthzenCaller.presented().");
    return matched ? { token: matched[2], scheme: matched[1].toLowerCase() }
      : { token: '', scheme: '' };
  }

  /**
   * Whether a token's audiences name this realm's /access/v1, with or
   * without the slash a permission base adds.
   *
   * @param audiences - the token's `aud` values
   * @param base - the realm's base URL
   * @returns true when one does
   */
  static audienceOk(audiences: unknown[], base: string): boolean {
    log.debug("Entering AuthzenCaller.audienceOk().");
    const exact = base + '/access/v1';
    const ok = (audiences || []).some(function (one: unknown) {
      return String(one) === exact || String(one) === exact + '/';
    });
    log.debug("Leaving AuthzenCaller.audienceOk(). " + ok);
    return ok;
  }

  /**
   * The roles a caller holds now. An entry's groups are the directory's
   * reading; an application's are the groups whose members name its entry,
   * which the role register does not read for an application by itself.
   *
   * @param caller - the caller
   * @returns the role names
   */
  rolesOf(caller: Caller): string[] {
    const { log, roles, applications } = this.deps;
    log.debug("Entering AuthzenCaller.rolesOf(). " + caller.kind);
    if (caller.kind === 'entry') {
      const held: string[] = (roles.rolesOf({ kind: 'user', name: caller.name,
                                              authenticated: true }) || [])
        .slice();
      // A BOUND EMBEDDED PEP HOLDS AUTHZEN_PEPS BY ITS BINDING (#2026).
      if (caller.embeddedIn && held.indexOf(AUTHZEN_ROLE) < 0) {
        held.push(AUTHZEN_ROLE);
      }
      log.debug("Leaving AuthzenCaller.rolesOf(). An entry.");
      return held;
    }
    let groups: string[] = [];
    const entry = caller.identifier ? applications.get(caller.identifier)
      : null;
    if (entry && entry.dn) {
      try {
        groups = (roles.groupsOf(String(entry.dn)) || []).map(String);
      } catch (e) {
        // No directory: an application in no group, which holds no group
        // role — the refusal below says so.
        log.debug("Caught in AuthzenCaller.rolesOf(): " +
                  ((e && e.message) || e));
        groups = [];
      }
    }
    log.debug("Leaving AuthzenCaller.rolesOf(). An application in " +
              groups.length + " group(s).");
    return roles.rolesOf({ kind: 'application', name: caller.clientId,
                           authenticated: true, groups: groups });
  }

  /**
   * Asks the access-control policy whether the caller may ask: resource
   * `authzen-api`, AUTHZEN_PEPS required. Answers 403 when it may not.
   *
   * @param req - the request
   * @param res - the response, written on a refusal
   * @param caller - the authenticated caller; its `roles` are filled in
   * @returns true when it may ask
   */
  mayAsk(req: Req, res: Res, caller: Caller): boolean {
    const self = this;
    const { log, config } = this.deps;
    log.debug("Entering AuthzenCaller.mayAsk().");
    caller.roles = self.rolesOf(caller);
    const policy = self.admission(caller, req.method,
                                  req.originalUrl || req.url);
    if (policy.allowed) {
      log.debug("Leaving AuthzenCaller.mayAsk(). Allowed.");
      return true;
    }
    log.info('authzen: the access policy refused ' + caller.name + '. ' +
             policy.why);
    self.forbidden(res, 'STS-AUTHZEN-0024',
      'The access policy refused this caller. ' + policy.why + ' The ' +
      'AuthZEN API requires the built-in ' + AUTHZEN_ROLE + ' role, held by ' +
      'membership of the group named by roles.authzenPepGroup ("' +
      String(config.value('roles.authzenPepGroup') || '') + '"). This ' +
      'caller is ' + caller.name + ' and holds ' +
      (caller.roles.length ? caller.roles.join(', ') : 'no role') + '.');
    log.debug("Leaving AuthzenCaller.mayAsk(). Refused.");
    return false;
  }

  /**
   * The access-control policy's answer about a caller whose roles are
   * filled in, for a method and a path: resource `authzen-api`,
   * AUTHZEN_PEPS required. Writes nothing — `mayAsk()` writes the refusal
   * for a request, and `edgeCallers()` asks it for each caller a remote
   * PEP is told about, so the two cannot ask different questions.
   *
   * @param caller - the caller, `roles` filled in
   * @param method - the HTTP method
   * @param path - the request path, the realm's prefix included
   * @returns `{ allowed, why }`
   */
  admission(caller: Caller, method: string, path: string): Admission {
    const { log, accessGate } = this.deps;
    log.debug("Entering AuthzenCaller.admission().");
    const policy = accessGate.check({
      resource: accessGate.RESOURCE.AUTHZEN_API,
      // WRITE, for `POST /xacml/pdp`'s reason: a decision is work a caller
      // directs on this service's thread, not a page it reads.
      action: accessGate.ACTION.WRITE,
      requiredRoles: [AUTHZEN_ROLE],
      subject: { name: caller.kind === 'entry' ? caller.name
                                                : caller.clientId,
                 kind: caller.kind === 'entry' ? 'user' : 'application',
                 authenticated: true, roles: caller.roles },
      context: { method: method, path: path }
    });
    log.debug("Leaving AuthzenCaller.admission(). " + !!policy.allowed);
    return { allowed: !!policy.allowed, why: String(policy.why || '') };
  }

  /**
   * The applications a caller is scoped to: an entry's
   * `stsAuthzenApplication`, and, when that entry is an application,
   * `appAuthzenApplication` and its own identifier. A bearer caller uses
   * `appAuthzenApplication` and its own identifiers.
   *
   * @param caller - the caller
   * @returns the application names, in order, without repeats
   */
  scopeOf(caller: Caller): string[] {
    const { log, applications, pip } = this.deps;
    log.debug("Entering AuthzenCaller.scopeOf(). " + caller.kind);
    const out: string[] = [];
    const add = function (value: unknown): void {
      log.debug("Entering add().");
      const text = String(value == null ? '' : value).trim();
      if (text && out.indexOf(text) < 0) {
        out.push(text);
      }
      log.debug("Leaving add().");
    };
    // A BOUND EMBEDDED PEP'S SCOPE IS ITS BINDING, AND ONLY IT (#2026).
    if (caller.embeddedIn) {
      log.debug("Leaving AuthzenCaller.scopeOf(). Embedded in " +
                caller.embeddedIn);
      return [caller.embeddedIn];
    }
    if (caller.kind === 'entry') {
      const stored = pip.locateSubject(caller.name);
      const values = stored
        ? pip.rawAttribute(stored.attributes, 'stsAuthzenApplication') : null;
      (Array.isArray(values) ? values : (values ? [values] : []))
        .forEach(add);
      // An mTLS caller is kind 'entry' with the directory DN, person or
      // application (#1202). byCertificate does not say which. A person
      // has no appIdentifier, so the rest adds nothing for them. An
      // application is scoped by appAuthzenApplication and by its own
      // identifier, the same set the bearer branch adds below.
      const ident = stored
        ? pip.rawAttribute(stored.attributes, 'appIdentifier') : null;
      const appId = Array.isArray(ident) ? String(ident[0] || '').trim()
                                         : String(ident || '').trim();
      if (appId) {
        add(appId);
        const entry = applications.get(appId);
        const scoped = entry && entry.fields
          ? Classes.Application.fromEntry(entry.fields).authzenApplication
          : null;
        (Array.isArray(scoped) ? scoped : (scoped ? [scoped] : []))
          .forEach(add);
      }
    } else {
      add(caller.identifier);
      add(caller.clientId);
      const entry = caller.identifier ? applications.get(caller.identifier)
        : null;
      // The application's scope is its concept's (#1579); a person's, above,
      // is named because no directory object of the model declares it.
      const values = entry && entry.fields
        ? Classes.Application.fromEntry(entry.fields).authzenApplication
        : null;
      (Array.isArray(values) ? values : (values ? [values] : []))
        .forEach(add);
    }
    log.debug("Leaving AuthzenCaller.scopeOf(). " + out.length);
    return out;
  }

  // ===========================================================================
  // THE CALLERS A REMOTE PEP'S EDGE PDP ADMITS (#1189).
  //
  // rcbj's decision on #1189: the `xacml-pep` container's AuthZEN edge PDP
  // admits callers by PULLING them from here (`GET
  // /xacml/pep/authzen-callers`), with the cost accepted that anybody holding
  // REMOTE_PEPS can read who may ask the PDP. So this is the three questions
  // above asked AHEAD of any request, of every certificate a candidate holds,
  // by the same functions a request is asked them by:
  //
  //   1. WHO. Each certificate goes through the certificate door's own
  //      reading — `xacml.ts`'s `certificateCaller()`, `callerIdentity()`
  //      without a socket, over `tls_client_certificates.js`'s one gate — so
  //      the NAME sent is the DN that door would resolve the certificate to,
  //      byte for byte the value a policy sees as
  //      `urn:sts:xacml:authzen:caller`, and the certificate is sent by the
  //      SHA-256 of its DER, which is what the edge compares.
  //   2. MAY THEY. `admission()`, the policy `mayAsk()` asks, for the path of
  //      each endpoint the edge serves, so the OUTCOME is sent — who holds
  //      AUTHZEN_PEPS now as the policy decides it — and not the membership.
  //   3. ABOUT WHICH APPLICATION. `scopeOf()`, as is.
  //
  // **THE CANDIDATES ARE THE GROUP'S MEMBERS** (`roles.authzenPepGroup`,
  // read by `authzen_admin.ts`), and their certificates are the two kinds
  // the door accepts: those stored in `userCertificate` on the entry (an
  // outside authority's, #1061 — and one of this service's own, if stored),
  // and the TLS client certificates this realm issued them that are still
  // valid (`activeFor()`). An entry the policy admits WITHOUT the role, or a
  // certificate enrolled over ACME, EST or SCEP and not stored on the entry,
  // is not found this way and is not listed: the edge is narrower there than
  // the service, never wider.
  //
  // **THE DOOR IS THE REALM'S.** The edge has mutual TLS only; a realm whose
  // `authzen.callerAuthentication` is `bearer` or `mtls+bearer` admits no
  // certificate alone, so it is sent no caller, and the edge admits nobody.
  //
  // **WHAT IS NOT KNOWN HERE IS NOT SENT AS KNOWN.** Whether a chain
  // verifies is each door's own (the service against its Client
  // Truststores, the edge against `PEP_AUTHZEN_CLIENT_CA`). Revocation is
  // the service's register only: a certificate it records as revoked is
  // left out, so a revocation of one it issued reaches the edge on the
  // poll, while an outside authority's CRL or OCSP answer never does.
  // ===========================================================================
  /**
   * The callers an edge PDP admits in the ambient realm: each the name a
   * policy sees, the SHA-256 of every certificate the door would resolve to
   * it, its application scope and the endpoints the policy admits it to.
   *
   * @returns `{ door, group, callers, members, candidates, unlocated,
   *   notAdmitted, unnamed, unreadable, truncated }`
   */
  edgeCallers(): any {
    const self = this;
    const { log, realms, errorCodes } = this.deps;
    log.debug("Entering AuthzenCaller.edgeCallers().");
    const door = self.door();
    const read = self.deps.loadAdmin().edgeCandidates(EDGE_MAX_MEMBERS) ||
      { group: '', total: 0, candidates: [], unlocated: 0 };
    const out: any = {
      door: door, group: String(read.group || ''), callers: [],
      members: Number(read.total || 0),
      candidates: (read.candidates || []).length,
      unlocated: Number(read.unlocated || 0),
      notAdmitted: 0, unnamed: 0, unreadable: 0,
      truncated: Number(read.total || 0) > EDGE_MAX_MEMBERS
    };
    if (door !== 'mtls') {
      log.debug("Leaving AuthzenCaller.edgeCallers(). The realm's door is " +
                door + ", which admits no certificate alone.");
      return out;
    }
    const xacml = self.deps.loadXacml();
    const named = new Map<string, any>();
    (read.candidates || []).forEach(function (candidate: any) {
      const held = self.edgeCertificatesOf(candidate);
      if (held.cut) {
        out.truncated = true;
      }
      out.unreadable += held.unreadable;
      held.certificates.forEach(function (one: any) {
        let identity: any = null;
        try {
          identity = xacml.certificateCaller(one.der);
        } catch (e) {
          log.debug("Caught in AuthzenCaller.edgeCallers(): " +
                    ((e && e.message) || e));
          identity = null;
        }
        if (!identity) {
          out.unreadable++;
          return;
        }
        if (!identity.verified || !identity.dn) {
          out.unnamed++;
          return;
        }
        const key = String(identity.dn).toLowerCase();
        const entry = named.get(key) ||
          { name: String(identity.dn), certificates: [] };
        if (!entry.certificates.some(function (c: any) {
          return c.sha256 === one.sha256;
        })) {
          entry.certificates.push({ sha256: one.sha256,
                                    source: one.source });
        }
        named.set(key, entry);
      });
    });
    const prefix = String(realms.currentPrefix() || '');
    Array.from(named.values()).forEach(function (entry: any) {
      const caller: Caller = { kind: 'entry', name: entry.name,
                               door: 'mtls', identifier: '', clientId: '',
                               roles: [] };
      caller.roles = self.rolesOf(caller);
      const endpoints = EDGE_ENDPOINTS.filter(function (one) {
        return self.admission(caller, 'POST', prefix + one.path).allowed;
      }).map(function (one) {
        return one.name;
      });
      if (!endpoints.length) {
        out.notAdmitted++;
        return;
      }
      out.callers.push({
        name: entry.name,
        certificates: entry.certificates.sort(function (a: any, b: any) {
          return a.sha256 < b.sha256 ? -1 : (a.sha256 > b.sha256 ? 1 : 0);
        }),
        applications: self.scopeOf(caller),
        endpoints: endpoints
      });
    });
    out.callers.sort(function (a: any, b: any) {
      const x = a.name.toLowerCase();
      const y = b.name.toLowerCase();
      return x < y ? -1 : (x > y ? 1 : 0);
    });
    if (out.truncated) {
      log.warn(errorCodes.tag('STS-AUTHZEN-0061') + 'authzen: the caller ' +
               'list a remote PEP pulled was cut: the group "' + out.group +
               '" has ' + out.members + ' member(s) and at most ' +
               EDGE_MAX_MEMBERS + ' are read, each with at most ' +
               EDGE_MAX_CERTIFICATES + ' certificates. A caller past the ' +
               'cut is refused at the edge and still answered here.');
    }
    if (out.unreadable) {
      log.warn(errorCodes.tag('STS-AUTHZEN-0062') + 'authzen: ' +
               out.unreadable + ' certificate(s) held by members of "' +
               out.group + '" could not be read for the caller list a ' +
               'remote PEP pulled, and were left out.');
    }
    log.debug("Leaving AuthzenCaller.edgeCallers(). " + out.callers.length +
              " caller(s).");
    return out;
  }

  // The certificates one candidate holds, each `{ der, sha256, source }`:
  // stored on its entry (`userCertificate`, either spelling, read as the
  // directory codec reads it for the index the door looks a digest up in),
  // then the TLS client certificates this realm issued it that are valid.
  private edgeCertificatesOf(candidate: any): any {
    const { log, realms } = this.deps;
    log.debug("Entering AuthzenCaller.edgeCertificatesOf(). " +
              candidate.kind + " " + candidate.name);
    const self = this;
    const codec = this.deps.loadCodec();
    const out: any[] = [];
    let unreadable = 0;
    let cut = false;
    const add = function (der: any, source: string): void {
      log.debug("Entering add().");
      if (!der) {
        unreadable++;
        log.debug("Leaving add(). Not a certificate.");
        return;
      }
      const sha256 = self.deps.sha256Hex(der);
      if (out.some(function (one: any) {
        return one.sha256 === sha256;
      })) {
        log.debug("Leaving add(). Already held.");
        return;
      }
      if (out.length >= EDGE_MAX_CERTIFICATES) {
        cut = true;
        log.debug("Leaving add(). Past the cap.");
        return;
      }
      out.push({ der: der, sha256: sha256, source: source });
      log.debug("Leaving add().");
    };
    // BY NAME ON PURPOSE (#1579): a certificate is stored under
    // `userCertificate` or `userCertificate;binary`, and a concept reads an
    // attribute without its options, so it would find only the first.
    const attributes = candidate.attributes || {};
    Object.keys(attributes).forEach(function (name: string) {
      const lower = name.toLowerCase();
      if (lower !== 'usercertificate;binary' && lower !== 'usercertificate') {
        return;
      }
      const values = attributes[name];
      (Array.isArray(values) ? values : [values]).forEach(function (value) {
        add(codec.certificateDerOf(value), 'stored');
      });
    });
    let issued: any[] = [];
    try {
      issued = this.deps.loadCertificates().activeFor(
        String(realms.currentId() || ''), candidate.name,
        candidate.kind === 'application' ? 'application' : 'person') || [];
    } catch (e) {
      // No certificate authority in this process: nothing was issued here,
      // so there is nothing of that kind to list.
      log.debug("Caught in AuthzenCaller.edgeCertificatesOf(): " +
                ((e && e.message) || e));
      issued = [];
    }
    issued.forEach(function (one: any) {
      add(codec.certificateDerOf(one && one.certificatePem), 'issued');
    });
    log.debug("Leaving AuthzenCaller.edgeCertificatesOf(). " + out.length +
              ".");
    return { certificates: out, unreadable: unreadable, cut: cut };
  }

  /**
   * Chooses the application a question is scoped to (decision 1).
   *
   * @param caller - the caller
   * @param asked - `context.application`, or ''
   * @returns `{ application }`, or `{ status, code, message }`
   */
  applicationOf(caller: Caller, asked: string): Scoped {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenCaller.applicationOf().");
    const scope = self.scopeOf(caller);
    if (asked) {
      if (scope.indexOf(asked) < 0) {
        log.debug("Leaving AuthzenCaller.applicationOf(). Out of scope.");
        return { status: HttpStatus.FORBIDDEN, code: 'STS-AUTHZEN-0025',
                 message: 'context.application "' + asked.slice(0, 120) +
                          '" is not one this caller may ask about.' };
      }
      log.debug("Leaving AuthzenCaller.applicationOf(). As asked.");
      return { application: asked };
    }
    if (scope.length === 1) {
      log.debug("Leaving AuthzenCaller.applicationOf(). The only one.");
      return { application: scope[0] };
    }
    if (!scope.length) {
      log.debug("Leaving AuthzenCaller.applicationOf(). None.");
      return { status: HttpStatus.FORBIDDEN, code: 'STS-AUTHZEN-0026',
               message: 'This caller is scoped to no application. An ' +
                        'administrator names the applications a caller may ' +
                        'ask about on its entry.' };
    }
    log.debug("Leaving AuthzenCaller.applicationOf(). Several.");
    return { status: HttpStatus.BAD_REQUEST, code: 'STS-AUTHZEN-0027',
             message: 'This caller may ask about ' + scope.length +
                      ' applications, so the request must name one in ' +
                      'context.application.' };
  }

  /**
   * The names a caller's own application is known by, whatever it may ask
   * about.
   *
   * @param caller - the caller
   * @returns its identifiers and client_id; empty when it is no application
   */
  ownNames(caller: Caller): string[] {
    const { log, pip } = this.deps;
    log.debug("Entering AuthzenCaller.ownNames().");
    const stored = caller.kind === 'entry'
      ? pip.locateSubject(caller.name) : null;
    const out = [caller.identifier, caller.clientId].concat(stored
      ? pip.rawAttribute(stored.attributes, 'appIdentifier') || [] : [])
      .filter(Boolean).map(String);
    log.debug("Leaving AuthzenCaller.ownNames(). " + out.length);
    return out;
  }

  /**
   * The application a gateway's external authorization check is about
   * (#3257). A gateway that is an application is scoped to itself as well, so
   * where it names none it means the only other one.
   *
   * @param caller - the caller
   * @param asked - the application it names, or ''
   * @returns `{ application }`, or `{ status, code, message }`
   */
  gatewayApplicationOf(caller: Caller, asked: string): Scoped {
    const { log } = this.deps;
    log.debug("Entering AuthzenCaller.gatewayApplicationOf().");
    let named = asked;
    if (!named) {
      const own = this.ownNames(caller);
      const others = this.scopeOf(caller).filter(function (one) {
        return own.indexOf(one) < 0;
      });
      named = others.length === 1 ? others[0] : '';
    }
    log.debug("Leaving AuthzenCaller.gatewayApplicationOf(). " + named);
    return this.applicationOf(caller, named);
  }
}

/**
 * The AuthZEN caller checks (#563): authentication by the realm's door,
 * the access-control policy, and the application scope.
 * @namespace
 */
export = {
  AuthzenCaller: AuthzenCaller,
  AUTHZEN_ROLE: AUTHZEN_ROLE,
  AUTHZEN_SCOPE: AUTHZEN_SCOPE,
  DOORS: DOORS,
  EDGE_ENDPOINTS: EDGE_ENDPOINTS,
  EDGE_MAX_MEMBERS: EDGE_MAX_MEMBERS,
  EDGE_MAX_CERTIFICATES: EDGE_MAX_CERTIFICATES,
  send: AuthzenCaller.send,
  presented: AuthzenCaller.presented,
  audienceOk: AuthzenCaller.audienceOk
};
