// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: hardware_tokens_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/hardware-tokens` (#1955 P1): Directory → Hardware tokens, for a
// machine (rule 7, the console/API parity rule) — and, since the console is
// a static application over `/admin-api` (#446), the operations the page is
// drawn from and posts to.
//
//   * `GET /admin-api/hardware-tokens` — the realm's tokens, paged (`page`,
//     `per`), filtered by `status` and searched by `q` (a serial, exactly,
//     or a username for that person's tokens). On an on-demand store the
//     unsearched list is the newest thousand rows and says so (`capped`).
//   * `POST /admin-api/hardware-tokens/lost` — reports one lost: the token
//     is marked and every credential on it, whoever registered it, is
//     retired by its kind's retirer (`common/hardware_tokens.ts`). A
//     credential that could not be retired is on the answer.
//
//   * `POST /admin-api/hardware-tokens/enrol-piv` (#1955 P2) — issues a PIV
//     slot certificate to the person `username` names, from a certificate
//     request and, optionally, its YubiKey PIV attestation: the console's
//     enrolment form, for a machine (`common/piv_enrolment.ts`).
//   * `GET /admin-api/hardware-tokens/yubiotp` (#2071) — the imported
//     YubiKey OTP inventory, paged, filtered by `status` and searched by
//     `q` (a serial, or a username, whose tokens are read off their entry,
//     the master copy). The YubiKey OTP tab's list and a person's YubiKey
//     OTP sub-tab.
//   * `POST /admin-api/hardware-tokens/issue-ssh` (#2071) — an
//     administrator issues an SSH user certificate to the person
//     `username` names, through the same core the person's own door uses
//     (`common/ssh_user_ca.ts`'s `adminIssue()`): their principals, the
//     policy about them, their entry written first.
//   * `GET /admin-api/hardware-tokens/escrowed` and `POST
//     /admin-api/hardware-tokens/recover-key` (#1955 P2, D7) — a person's
//     escrowed piv-key-management certificates, and the recovery of one's
//     key, which the access-control policy decides on PIV_KEY_RECOVERY
//     beside Admin Write, and audits.
//
// **THE ACTOR IS THE TOKEN'S SUBJECT, NEVER THE BODY'S**, as every act of
// this API is (#1579). Nothing here records a serial: a token reaches the
// register only from attestation.
// ---------------------------------------------------------------------------

import ApiRows = require('../common/api_rows');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import adminViews = require('../admin-core/admin_views');
import HttpStatus = require('../common/http_status');
import AdminCoreProperties = require('../admin-core/properties');
// The shortest statement taken, `admin_actions.ts`'s own (#1504).
const MIN_EVIDENCE_LENGTH = AdminCoreProperties.MIN_EVIDENCE_LENGTH;

type Json = any;

interface HardwareTokensApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  adminViews: typeof adminViews;
  // The register, lazily: it is only asked inside a handler.
  loadTokens(): Json;
  loadPersistence(): Json;
  // #1955 P4: the imported OATH token inventory, the same way.
  loadOath(): Json;
  // #1955 P5: the YubiKey OTP inventory and the YK-VAL clients.
  loadYubi(): Json;
  // The PIV enrolment form and escrow (#1955 P2), lazily, for the same
  // reason.
  loadPivEnrolment(): Json;
  // The SSH user CA (the #1955 review): a person's certificates and an
  // administrator's revocation, lazily for the same reason.
  loadSshUserCa(): Json;
  // The account signals (#2163): a token assigned here is a credential
  // added, told as every other door tells one. Optional, so a test's deps
  // built before it tell nothing.
  loadSignals?(): Json;
}

// The acts, in the order the unknown-action sentence names them.
const ACTIONS = ['lost', 'unblock', 'merge', 'name-maker', 'enrol-piv',
                 'recover-key', 'revoke-ssh', 'issue-ssh'];

const BASE = '/admin-api';

/**
 * The `/admin-api/hardware-tokens` operations: the list and the lost-key
 * act.
 */
class HardwareTokensApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, the paging helper
   *   and a loader of the register
   */
  constructor(private readonly deps: HardwareTokensApiDeps) {
    deps.log.debug("Entering HardwareTokensApi.constructor().");
    deps.log.debug("Leaving HardwareTokensApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): HardwareTokensApiDeps {
    helpers.log.debug("Entering HardwareTokensApi.defaultDeps().");
    helpers.log.debug("Leaving HardwareTokensApi.defaultDeps().");
    return {
      log: helpers.log, parseBody: helpers.parseBody,
      errorCodes: errorCodes, adminViews: adminViews,
      loadPersistence: function (): Json {
        return require('../persistence/persistence');
      },
      loadTokens: function (): Json {
        return require('../common/hardware_tokens');
      },
      loadOath: function (): Json {
        return require('../common/oath_tokens');
      },
      loadYubi: function (): Json {
        return require('../common/yubiotp_store');
      },
      loadPivEnrolment: function (): Json {
        return require('../common/piv_enrolment');
      },
      loadSshUserCa: function (): Json {
        return require('../common/ssh_user_ca');
      },
      loadSignals: function (): Json {
        return require('../ssf/account_signals');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: HardwareTokensApi): void {
    helpers.log.debug("Entering HardwareTokensApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving HardwareTokensApi.wire().");
  }

  // Whether a PERSON's sign-in behind this token is older than
  // `account.recentAuthMinutes` (zero: never asked), the management API's
  // `reauthenticationOwed()` rule.
  /**
   * Whether the caller must sign in again before a recovery.
   *
   * @param caller - `res.locals.apiCaller`
   * @returns true when the sign-in is stale
   */
  static signInIsStale(caller: Json): boolean {
    helpers.log.debug("Entering HardwareTokensApi.signInIsStale().");
    // THE MANAGEMENT API'S OWN RULE, NOT A COPY OF IT (#2767): the copy
    // that stood here missed #2762, so a service account was asked to sign
    // in again. Required at the request, because that module requires this
    // one at load.
    const api: Json = require('./admin_api');
    const stale = api.AdminApi.signInIsStale(caller) === true;
    helpers.log.debug("Leaving HardwareTokensApi.signInIsStale(). " + stale);
    return stale;
  }

  // RFC 9470's answer, as the management API's `refuseStaleSignIn()` sends
  // it, so the console signs in again in its popup and resends.
  private refuseStaleSignIn(req: Json, res: Json, action: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering HardwareTokensApi.refuseStaleSignIn().");
    const limit = Number(require('../common/config')
      .value('account.recentAuthMinutes')) * 60;
    const scheme = /^dpop /i.test(String(req.headers.authorization || ''))
      ? 'DPoP' : 'Bearer';
    res.set('WWW-Authenticate', scheme +
            ' error="insufficient_user_authentication", max_age=' + limit);
    codes.mark(res, 'STS-API-0145');
    this.sendJson(res, HttpStatus.UNAUTHORIZED, { ok: false,
      error: 'insufficient_user_authentication',
      errors: [action === 'unblock'
        ? 'Sign in again to unblock a hardware token.'
        : (action === 'recover-key'
          ? 'Sign in again to recover an escrowed key.'
          : 'Sign in again to name the maker of a token.')] });
    log.debug("Leaving HardwareTokensApi.refuseStaleSignIn().");
  }

  /**
   * Sends a JSON body with `Cache-Control: no-store`.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body, serialised with indentation
   */
  sendJson<R, S extends number>(res: R, status: S,
           body: IyaApi.AnswerOf<R, S>): void;
  sendJson(res: any, status: number, body: any): void {
    const { log } = this.deps;
    log.debug("Entering HardwareTokensApi.sendJson(). status=" + status);
    res.status(status).type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving HardwareTokensApi.sendJson().");
  }

  // The list as the page draws it: the register's page, with the paging
  // the console's pager reads (`admin_views.pagingOf()`).
  /**
   * The realm's tokens, one page.
   *
   * @param query - `q`, `status`, `page`, `per`
   * @returns `{ tokens, paging, capped, q, status }`
   */
  async view(query: Json): Promise<Json> {
    const { log, adminViews: views } = this.deps;
    log.debug("Entering HardwareTokensApi.view().");
    const q = String((query && query.q) || '').slice(0, 256);
    const status = String((query && query.status) || '');
    const tokens = this.deps.loadTokens();
    const per = Math.max(1, Math.min(300,
      parseInt(String((query && query.per) || ''), 10) || 50));
    const asked = Math.max(1, parseInt(String((query && query.page) || ''),
                                       10) || 1);
    let page: Json = await tokens.list({ q: q, status: status,
      offset: (asked - 1) * per, limit: per });
    const paging = views.pagingOf({ page: asked, per: per }, page.total,
                                  { noun: 'tokens' });
    if (paging.offset !== (asked - 1) * per) {
      // A page past the end: the last one, as every paged list answers.
      page = await tokens.list({ q: q, status: status,
                                 offset: paging.offset, limit: per });
    }
    log.debug("Leaving HardwareTokensApi.view(). " + page.tokens.length);
    // The pager's members, the offset left out (the page says which rows).
    // #1955 P2: the enrolment form's rules, and the escrowed certificates
    // of the person a search names (none for a serial or nobody).
    // The #1955 review: the SSH user certificates of the person a search
    // names, revocable from the page (rule 7).
    let ssh: Json[] = [];
    try {
      ssh = q ? await this.deps.loadSshUserCa().certificatesOfPerson(
        require('../common/realms').currentId(), q) : [];
    } catch (e) {
      log.error(this.deps.errorCodes.tag('STS-SSHCA-0005') + 'hardware ' +
                'tokens: the SSH certificates of ' + q + ' could not be ' +
                'read: ' + ((e && e.message) || e));
      ssh = [];
    }
    const heard = this.deps.loadPersistence().globalChangesHeard();
    // Product mode refuses for it, and development does not.
    const refusing = heard.behind &&
      require('../common/mode').refusesWhileDeviceReportsUnheard();
    return { blockCheck: { refusing: refusing, why: heard.why,
                           lastHeardAt: heard.lastHeardAt },
             piv: this.pivRules(),
             escrowed: q ? this.deps.loadPivEnrolment().escrowedOf(q) : [],
             sshCertificates: ssh,
             tokens: page.tokens,
             paging: { page: paging.page, pages: paging.pages,
                       perPage: paging.perPage, firstRow: paging.firstRow,
                       lastRow: paging.lastRow, total: paging.total,
                       param: paging.param, noun: paging.noun },
             capped: !!page.capped, q: q, status: status };
  }

  // What the enrolment form may issue here: the PIV profiles EST's list
  // holds, and the two switches.
  private pivRules(): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokensApi.pivRules().");
    const cfg = require('../common/config');
    const raw = cfg.value('est.allowedProfiles');
    const allowed = (Array.isArray(raw) ? raw : String(raw || '').split(','))
      .map(function (one: unknown): string {
        return String(one).trim();
      });
    log.debug("Leaving HardwareTokensApi.pivRules().");
    return { profiles: ['piv-auth', 'piv-sign', 'piv-key-management',
                        'piv-card-auth'].filter(function (one) {
               return allowed.indexOf(one) >= 0;
             }),
             requireAttestation: cfg.value('piv.requireAttestation') === true,
             keyEscrow: cfg.value('piv.keyEscrow') === true };
  }

  /**
   * The OATH token inventory, one page.
   *
   * @param query - `q`, `status`, `page`, `per`
   * @returns `{ tokens, paging, capped, q, status }`
   */
  async oathView(query: Json): Promise<Json> {
    const { log, adminViews: views } = this.deps;
    log.debug("Entering HardwareTokensApi.oathView().");
    const q = String((query && query.q) || '').slice(0, 256);
    const status = String((query && query.status) || '');
    const oath = this.deps.loadOath();
    const per = Math.max(1, Math.min(300,
      parseInt(String((query && query.per) || ''), 10) || 50));
    const asked = Math.max(1, parseInt(String((query && query.page) || ''),
                                       10) || 1);
    let page: Json = await oath.list({ q: q, status: status,
      offset: (asked - 1) * per, limit: per });
    const paging = views.pagingOf({ page: asked, per: per }, page.total,
                                  { noun: 'tokens' });
    if (paging.offset !== (asked - 1) * per) {
      page = await oath.list({ q: q, status: status,
                               offset: paging.offset, limit: per });
    }
    log.debug("Leaving HardwareTokensApi.oathView().");
    return { tokens: page.tokens,
             paging: { page: paging.page, pages: paging.pages,
                       perPage: paging.perPage, firstRow: paging.firstRow,
                       lastRow: paging.lastRow, total: paging.total,
                       param: paging.param, noun: paging.noun },
             capped: !!page.capped, q: q, status: status };
  }

  /**
   * The YubiKey OTP inventory, one page (#2071).
   *
   * @param query - `q`, `status`, `page`, `per`
   * @returns `{ tokens, paging, capped, q, status }`
   */
  async yubiView(query: Json): Promise<Json> {
    const { log, adminViews: views } = this.deps;
    log.debug("Entering HardwareTokensApi.yubiView().");
    const q = String((query && query.q) || '').slice(0, 256);
    const status = String((query && query.status) || '');
    const yubi = this.deps.loadYubi();
    const per = Math.max(1, Math.min(300,
      parseInt(String((query && query.per) || ''), 10) || 50));
    const asked = Math.max(1, parseInt(String((query && query.page) || ''),
                                       10) || 1);
    let page: Json = await yubi.list({ q: q, status: status,
      offset: (asked - 1) * per, limit: per });
    const paging = views.pagingOf({ page: asked, per: per }, page.total,
                                  { noun: 'tokens' });
    if (paging.offset !== (asked - 1) * per) {
      page = await yubi.list({ q: q, status: status,
                               offset: paging.offset, limit: per });
    }
    log.debug("Leaving HardwareTokensApi.yubiView().");
    return { tokens: page.tokens,
             paging: { page: paging.page, pages: paging.pages,
                       perPage: paging.perPage, firstRow: paging.firstRow,
                       lastRow: paging.lastRow, total: paging.total,
                       param: paging.param, noun: paging.noun },
             capped: !!page.capped, q: q, status: status };
  }

  /** The OATH inventory's acts on `/hardware-tokens/:action` (#1955 P4). */
  // The acts that ask a person for a recent sign-in, and what for.
  static readonly RECENT_SIGN_IN = ['recover-key', 'unblock', 'name-maker',
                                    'name-oath-maker'];
  static readonly OATH_ACTIONS = ['import-pskc', 'assign-oath',
                                  'name-oath-maker', 'remove-oath'];

  /** The YubiKey OTP acts on the same route (#1955 P5). */
  static readonly YUBI_ACTIONS = ['import-yubiotp', 'assign-yubiotp',
                                  'remove-yubiotp', 'ykval-client-add',
                                  'ykval-client-remove'];

  // The status a refused report or unblock is answered with.
  private static lossStatus(result: Json): number {
    helpers.log.debug("Entering HardwareTokensApi.lossStatus().");
    const code = errorCodes.codeOf(result);
    helpers.log.debug("Leaving HardwareTokensApi.lossStatus().");
    return ['STS-HWTOKEN-0006', 'STS-HWTOKEN-0022',
            'STS-HWTOKEN-0031', 'STS-HWTOKEN-0033'].indexOf(code) >= 0
      ? HttpStatus.CONFLICT
      : (['STS-HWTOKEN-0020', 'STS-HWTOKEN-0021', 'STS-HWTOKEN-0030',
          'STS-HWTOKEN-0032'].indexOf(code) >= 0 ? HttpStatus.BAD_REQUEST
                                                 : HttpStatus.NOT_FOUND);
  }

  /**
   * Answers `unblock` (#3147): a device reported lost or stolen that was
   * recovered may be registered again.
   *
   * @param res - the response
   * @param actor - the token's subject
   * @param body - the parsed body, `{ key, reason }`
   */
  unblock(res: Json, actor: string, body: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering HardwareTokensApi.unblock().");
    const self = this;
    this.deps.loadTokens().unblock({ key: String(body.key || ''),
      reason: body.reason, actor: actor, via: 'api'
    }).then(function (result: Json): void {
      if (!result.ok) {
        // error-code: none — the act's own code, read off the result
        codes.mark(res, codes.codeOf(result) || 'STS-HWTOKEN-0005');
        self.sendJson(res, HardwareTokensApi.lossStatus(result), {
          ok: false, errors: result.errors || [String(result.error || '')] });
        return;
      }
      self.sendJson(res, 200, { ok: true,
        message: 'Hardware token ' + result.token.key + ' is unblocked. ' +
          'Its old credentials stay revoked; new ones may be registered ' +
          'on it.', token: result.token });
    }, function (e: any): void {
      log.error(codes.tag('STS-HWTOKEN-0013') + 'the unblock act failed: ' +
                ((e && e.message) || e));
      codes.mark(res, 'STS-HWTOKEN-0013');
      self.sendJson(res, 500, { ok: false, errors: [
        'The hardware token could not be unblocked.'] });
    });
    log.debug("Leaving HardwareTokensApi.unblock().");
  }

  /**
   * Answers `merge` (#3195): two records of one device made one.
   *
   * @param res - the response
   * @param actor - the token's subject
   * @param body - the parsed body, `{ key, duplicate }`
   */
  merge(res: Json, actor: string, body: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering HardwareTokensApi.merge().");
    const self = this;
    this.deps.loadTokens().merge({ key: String(body.key || ''),
      duplicate: String(body.duplicate || ''), actor: actor, via: 'api'
    }).then(function (result: Json): void {
      if (!result.ok) {
        // error-code: none — the act's own code, read off the result
        codes.mark(res, codes.codeOf(result) || 'STS-HWTOKEN-0005');
        self.sendJson(res, HardwareTokensApi.lossStatus(result), {
          ok: false, errors: result.errors || [String(result.error || '')] });
        return;
      }
      const ended = result.retired.length + result.notRetired.length;
      self.sendJson(res, HttpStatus.OK, { ok: true,
        message: 'Hardware token ' + result.merged + ' is merged into ' +
          result.token.key + '.' + (ended
            ? ' The device was reported lost, so ' + result.retired.length +
              ' credential(s) of the other record were retired, ' +
              result.notRetired.length + ' not.' : ''),
        token: result.token,
        retired: HardwareTokensApi.withoutCodes(result.retired),
        notRetired: HardwareTokensApi.withoutCodes(result.notRetired) });
    }, function (e: any): void {
      log.error(codes.tag('STS-HWTOKEN-0013') + 'the merge failed: ' +
                ((e && e.message) || e));
      codes.mark(res, 'STS-HWTOKEN-0013');
      self.sendJson(res, HttpStatus.INTERNAL_SERVER_ERROR, { ok: false,
        errors: ['The two hardware tokens could not be merged.'] });
    });
    log.debug("Leaving HardwareTokensApi.merge().");
  }

  // What an answer adds where naming a maker lets a token go (#3195).
  private static ofOthers(others: string[]): string {
    helpers.log.debug("Entering HardwareTokensApi.ofOthers().");
    helpers.log.debug("Leaving HardwareTokensApi.ofOthers().");
    return others.length ? ' Its serial number is also on ' +
      others.join(', ') + ', which is now taken for another maker\'s device. ' +
      'If it is the same device, report this one too.' : '';
  }

  /**
   * Answers `name-maker` (#3195): the maker of a record that names none.
   *
   * @param res - the response
   * @param actor - the token's subject
   * @param body - the parsed body, `{ key, manufacturer }`
   */
  nameMaker(res: Json, actor: string, body: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering HardwareTokensApi.nameMaker().");
    const self = this;
    this.deps.loadTokens().nameMaker({ key: String(body.key || ''),
      manufacturer: String(body.manufacturer || ''), actor: actor, via: 'api'
    }).then(function (result: Json): void {
      if (!result.ok) {
        // error-code: none — the act's own code, read off the result
        codes.mark(res, codes.codeOf(result) || 'STS-HWTOKEN-0005');
        self.sendJson(res, HardwareTokensApi.lossStatus(result), {
          ok: false, errors: result.errors || [String(result.error || '')] });
        return;
      }
      self.sendJson(res, HttpStatus.OK, { ok: true,
        message: 'The maker of hardware token ' + result.token.key + ' is ' +
          result.token.vendor + '.' +
          HardwareTokensApi.ofOthers(result.others),
        token: result.token });
    }, function (e: any): void {
      log.error(codes.tag('STS-HWTOKEN-0013') + 'the naming of a maker ' +
                'failed: ' + ((e && e.message) || e));
      codes.mark(res, 'STS-HWTOKEN-0013');
      self.sendJson(res, HttpStatus.INTERNAL_SERVER_ERROR, { ok: false,
        errors: ['The maker could not be named.'] });
    });
    log.debug("Leaving HardwareTokensApi.nameMaker().");
  }

  // A TOKEN AN ADMINISTRATOR GAVE A PERSON IS A CREDENTIAL ADDED (#2163),
  // told as CAEP credential-change and mailed to the person, as the portal's
  // claim of the same token is. Never throws: the token is assigned.
  private tokenAssigned(username: string, typeName: string, ref: string,
                        actor: string): void {
    const { log } = this.deps;
    log.debug("Entering HardwareTokensApi.tokenAssigned(). " + typeName);
    try {
      const signals = this.deps.loadSignals ? this.deps.loadSignals() : null;
      if (signals && typeof signals.credentialChanged === 'function') {
        signals.credentialChanged({ username: username,
          credentialType: signals[typeName], changeType: 'create',
          initiatingEntity: 'admin', via: 'api',
          reasonAdmin: 'An administrator (' + (actor || 'unnamed') +
                       ') assigned token ' + ref + ' to ' + username + '.',
          reasonUser: 'An administrator gave you a one-time code token.' });
      }
    } catch (e) {
      log.debug("Caught in HardwareTokensApi.tokenAssigned(): " +
                ((e && e.message) || e));
      // The assignment stands whether or not anybody is told.
    }
    log.debug("Leaving HardwareTokensApi.tokenAssigned().");
  }

  // -------------------------------------------------------------------------
  // THE OATH ACTS (#1955 P4). `import-pskc` takes the seed file's XML text
  // and its pre-shared key or password, which reach `pskc.open()` and
  // nothing else — no audit row, no log line, no answer names them.
  // `assign-oath` gives an unassigned token to a named person;
  // `remove-oath` removes one imported by mistake.
  // -------------------------------------------------------------------------
  /**
   * Carries out one OATH inventory act and answers it.
   *
   * @param req - the request
   * @param res - the response
   * @param action - one of OATH_ACTIONS
   * @param body - the parsed body
   * @param actor - the token's subject
   */
  oathAction(req: Json, res: Json, action: string, body: Json,
             actor: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering HardwareTokensApi.oathAction(). " + action);
    const self = this;
    const oath = this.deps.loadOath();
    Promise.resolve().then(function (): Json {
      if (action === 'import-pskc') {
        return oath.importPskc({ pskc: String(body.pskc || ''),
                                 preSharedKey: body.preSharedKey,
                                 password: body.password,
                                 manufacturer: body.manufacturer,
                                 actor: actor, via: 'api' });
      }
      if (action === 'name-oath-maker') {
        return oath.nameMaker({ key: String(body.key || ''),
                                manufacturer: String(body.manufacturer || ''),
                                actor: actor, via: 'api' });
      }
      if (action === 'assign-oath') {
        return oath.assign({ key: String(body.key || ''),
                             username: String(body.username || ''),
                             actor: actor, via: 'api' });
      }
      return oath.remove({ key: String(body.key || ''), actor: actor,
                           via: 'api' });
    }).then(function (result: Json): void {
      if (!result.ok) {
        // error-code: none — the act's own code, read off the result
        const code = codes.codeOf(result) || 'STS-OATH-0040';
        codes.mark(res, code);
        self.sendJson(res, code === 'STS-OATH-0040' ? 404
          : (['STS-OATH-0041', 'STS-OATH-0049', 'STS-OATH-0053',
              'STS-HWTOKEN-0029'].indexOf(code) >= 0 ? HttpStatus.CONFLICT
                                                     : 400),
          { ok: false, errors: result.errors ||
                               [String(result.error || '')] });
        log.debug("Leaving HardwareTokensApi.oathAction(). Refused.");
        return;
      }
      if (action === 'import-pskc') {
        // NO ERROR CODE IN THE ANSWER (the root CLAUDE.md's rule): a key
        // skipped says why in English; its code is on the audit row.
        self.sendJson(res, 200, { ok: true,
          message: result.imported.length + ' token(s) imported, ' +
                   result.skipped.length + ' skipped.' +
                   (result.noMaker.length
                     ? ' WARNING: the file does not name the maker of ' +
                       result.noMaker.length + ' of them, so nothing can ' +
                       'tell whether one is a device already recorded here. ' +
                       'Name the maker of each before you hand it out.'
                     : ''),
          noMaker: result.noMaker,
          protection: String(result.protection || ''),
          imported: result.imported,
          skipped: (result.skipped || []).map(function (r: Json): Json {
            return { index: Number(r.index || 0),
                     serial: String(r.serial || ''),
                     keyId: String(r.keyId || ''),
                     why: String(r.why || '') };
          }) });
      } else if (action === 'assign-oath') {
        self.tokenAssigned(String(body.username || ''),
          String((result.token && result.token.kind) || '') === 'totp'
            ? 'TOTP_CREDENTIAL_TYPE' : 'HOTP_CREDENTIAL_TYPE',
          String((result.token && result.token.key) || ''), actor);
        self.sendJson(res, 200, { ok: true,
          message: 'Token ' + result.token.key + ' is assigned to ' +
                   result.token.holder + '.', token: result.token });
      } else if (action === 'name-oath-maker') {
        self.sendJson(res, HttpStatus.OK, { ok: true,
          message: 'The maker of token ' + result.token.key + ' is ' +
                   result.token.vendor + '.' +
                   HardwareTokensApi.ofOthers(result.others),
          token: result.token });
      } else {
        self.sendJson(res, 200, { ok: true,
          message: 'Token ' + result.key + ' is removed from the ' +
                   'inventory.', key: String(result.key) });
      }
      log.debug("Leaving HardwareTokensApi.oathAction(). Done.");
    }, function (e: any): void {
      log.error(codes.tag('STS-OATH-0045') + 'an OATH token act (' + action +
                ') failed: ' + ((e && e.message) || e));
      codes.mark(res, 'STS-OATH-0045');
      self.sendJson(res, 500, { ok: false, errors: [
        'The OATH token inventory could not be changed.'] });
      log.debug("Leaving HardwareTokensApi.oathAction(). Threw.");
    });
  }

  // -------------------------------------------------------------------------
  // THE YUBIKEY OTP ACTS (#1955 P5). The CSV and the OTP reach the store
  // and nothing else: no log line names them. A YK-VAL client's HMAC key
  // is answered once, on create, and is not logged.
  // -------------------------------------------------------------------------
  /**
   * Carries out one YubiKey OTP act and answers it.
   *
   * @param req - the request
   * @param res - the response
   * @param action - one of YUBI_ACTIONS
   * @param body - the parsed body
   * @param actor - the token's subject
   */
  yubiAction(req: Json, res: Json, action: string, body: Json,
             actor: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering HardwareTokensApi.yubiAction(). " + action);
    const self = this;
    const yubi = this.deps.loadYubi();
    Promise.resolve().then(function (): Json {
      if (action === 'import-yubiotp') {
        return yubi.importCsv({ csv: String(body.csv || ''),
                                actor: actor, via: 'api' });
      }
      if (action === 'assign-yubiotp') {
        return yubi.assign({ serial: String(body.serial || ''),
                             username: String(body.username || ''),
                             otp: String(body.otp || ''),
                             actor: actor, via: 'api' });
      }
      if (action === 'remove-yubiotp') {
        return yubi.remove({ serial: String(body.serial || ''),
                             actor: actor, via: 'api' });
      }
      if (action === 'ykval-client-add') {
        return yubi.addClient({ id: String(body.id || ''), actor: actor });
      }
      return yubi.removeClient({ id: String(body.id || ''), actor: actor });
    }).then(function (result: Json): void {
      if (!result || !result.ok) {
        // error-code: none — the act's own code, read off the result
        const code = codes.codeOf(result) || 'STS-YUBIOTP-0027';
        const missing = code === 'STS-YUBIOTP-0023' ||
                        code === 'STS-YUBIOTP-0015';
        const conflict = code === 'STS-YUBIOTP-0022';
        codes.mark(res, code);
        self.sendJson(res, missing ? 404 : (conflict ? 409 : 400),
          { ok: false, errors: (result && result.errors) ||
                               [String((result && result.error) || '')] });
        log.debug("Leaving HardwareTokensApi.yubiAction(). Refused.");
        return;
      }
      switch (action) {
        case 'import-yubiotp':
          self.sendJson(res, 200, { ok: true,
            message: result.imported.length + ' YubiKey OTP row(s) ' +
                     'imported, ' + result.skipped.length + ' skipped.',
            imported: result.imported,
            skipped: (result.skipped || []).map(function (r: Json): Json {
              return { serial: String(r.serial || ''),
                       why: String(r.why || '') };
            }) });
          break;
        case 'assign-yubiotp':
          self.tokenAssigned(String(body.username || ''),
            'YUBIOTP_CREDENTIAL_TYPE',
            String((result.token && result.token.serial) || ''), actor);
          self.sendJson(res, 200, { ok: true,
            message: 'YubiKey OTP ' + result.token.serial +
                     ' is assigned to ' + result.token.holder + '.',
            token: result.token });
          break;
        case 'remove-yubiotp':
          self.sendJson(res, 200, { ok: true,
            message: 'YubiKey OTP ' + result.serial +
                     ' is removed from the inventory.',
            serial: String(result.serial) });
          break;
        case 'ykval-client-add':
          self.sendJson(res, 200, { ok: true,
            message: 'YK-VAL client ' + result.id +
                     ' is created. Its key is shown once.',
            id: String(result.id), key: String(result.key) });
          break;
        default:
          self.sendJson(res, 200, { ok: true,
            message: 'YK-VAL client ' + result.id + ' is removed.',
            id: String(result.id) });
          break;
      }
      log.debug("Leaving HardwareTokensApi.yubiAction(). Done.");
    }, function (e: any): void {
      log.error(codes.tag('STS-YUBIOTP-0027') + 'a YubiKey OTP act (' +
                action + ') failed: ' + ((e && e.message) || e));
      codes.mark(res, 'STS-YUBIOTP-0027');
      self.sendJson(res, 500, { ok: false, errors: [
        'The YubiKey OTP inventory could not be changed.'] });
      log.debug("Leaving HardwareTokensApi.yubiAction(). Threw.");
    });
  }

  /**
   * The retired rows of a lost-key act, each without its error code.
   *
   * @param rows - the act's rows
   * @returns the rows an answer carries
   */
  static withoutCodes(rows: Json[]): Json[] {
    helpers.log.debug("Entering HardwareTokensApi.withoutCodes().");
    helpers.log.debug("Leaving HardwareTokensApi.withoutCodes().");
    return (rows || []).map(function (r: Json): Json {
      return { kind: String(r.kind), ref: String(r.ref),
               label: String(r.label || ''), ok: !!r.ok,
               why: String(r.why || ''),
               sessionsEnded: Number(r.sessionsEnded || 0) };
    });
  }

  // A refusal's status, held to the ones the model gives these acts.
  static statusOf(answer: Json, allowed: number[]): number {
    helpers.log.debug("Entering HardwareTokensApi.statusOf().");
    const status = Number((answer && answer.status) || 400);
    helpers.log.debug("Leaving HardwareTokensApi.statusOf().");
    return allowed.indexOf(status) >= 0 ? status : 400;
  }

  // AN ADMINISTRATOR REVOKES A PERSON'S SSH CERTIFICATE (the #1955 review,
  // rule 7): the serial must be the person's `username` names.
  /**
   * Answers `revoke-ssh`.
   *
   * @param res - the response
   * @param actor - the token's subject
   * @param body - `{ username, serial }`
   */
  revokeSsh(res: Json, actor: string, body: Json): void {
    const { log, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering HardwareTokensApi.revokeSsh().");
    const username = String(body.username || '').slice(0, 256);
    const serial = String(body.serial || '').slice(0, 64);
    Promise.resolve().then(function (): Json {
      return self.deps.loadSshUserCa().adminRevoke({
        realm: require('../common/realms').currentId(), username: username,
        serialHex: serial, actor: actor, via: 'api' });
    }).then(function (done: Json): void {
      if (!done || !done.ok) {
        // error-code: none — the act's own code, read off the result
        codes.mark(res, codes.codeOf(done) || 'STS-PKI-0291');
        const code = codes.codeOf(done);
        self.sendJson(res, code === 'STS-PKI-0290' ? 503
          : (code === 'STS-PKI-0291' || code === 'STS-SSHCA-0004' ? 404
                                                                  : 400),
          { ok: false, errors: (done && done.errors) || ['refused'] });
        log.debug("Leaving HardwareTokensApi.revokeSsh(). Refused.");
        return;
      }
      self.sendJson(res, 200, { ok: true, serialHex: String(done.serialHex),
        message: 'The SSH user certificate ' + String(done.serialHex) +
                 ' of ' + username + ' is revoked, and the realm\'s KRL ' +
                 'lists it.' });
      log.debug("Leaving HardwareTokensApi.revokeSsh(). Revoked.");
    }).catch(function (e: Json): void {
      log.error(codes.tag('STS-SSHCA-0005') + 'hardware tokens: revoking ' +
                'an SSH certificate threw: ' + ((e && e.message) || e));
      codes.mark(res, 'STS-SSHCA-0005');
      self.sendJson(res, 500, { ok: false, errors: [
        'The SSH certificate could not be revoked.'] });
      log.debug("Leaving HardwareTokensApi.revokeSsh(). Threw.");
    });
  }

  // AN ADMINISTRATOR ISSUES A PERSON'S SSH CERTIFICATE (#2071, rule 7):
  // the person's own core, `adminIssue()`, which writes their entry first.
  // `principals` is a list or the console's comma-separated text; none is
  // the person's uid.
  /**
   * Answers `issue-ssh`.
   *
   * @param res - the response
   * @param actor - the token's subject
   * @param body - `{ username, publicKey, principals?, lifetimeS?,
   *   attestation?, attestationChallenge? }`
   */
  issueSsh(res: Json, actor: string, body: Json): void {
    const { log, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering HardwareTokensApi.issueSsh().");
    const username = String(body.username || '').slice(0, 256);
    const principals = (Array.isArray(body.principals) ? body.principals
      : String(body.principals || '').split(','))
      .map(function (one: unknown): string {
        return String(one).trim();
      }).filter(Boolean);
    const lifetime = String(body.lifetimeS === undefined ? ''
                                                         : body.lifetimeS);
    Promise.resolve().then(function (): Json {
      return self.deps.loadSshUserCa().adminIssue({
        realm: require('../common/realms').currentId(), username: username,
        publicKey: String(body.publicKey || ''), principals: principals,
        lifetimeS: lifetime.trim() ? Number(lifetime) : undefined,
        attestation: body.attestation ? String(body.attestation) : '',
        attestationChallenge: body.attestationChallenge
          ? String(body.attestationChallenge) : '',
        actor: actor, via: 'api' });
    }).then(function (done: Json): void {
      if (!done || !done.ok) {
        // error-code: none — the act's own code, read off the result
        const code = String(codes.codeOf(done) || 'STS-SSHCA-0011');
        codes.mark(res, code);
        self.sendJson(res, code === 'STS-PKI-0290' || code === 'STS-PKI-0297'
          ? 503 : (code === 'STS-SSHCA-0004' ? 404
            : (code === 'STS-PKI-0293' || code === 'STS-PKI-0294' ||
               code === 'STS-SSHCA-0002' ? 403 :
               code === 'STS-SSHCA-0012' ? 429 : 400)),
          { ok: false, errors: (done && done.errors) || ['refused'] });
        log.debug("Leaving HardwareTokensApi.issueSsh(). Refused.");
        return;
      }
      const out: Json = { ok: true,
        message: 'The SSH user certificate ' + String(done.serialHex) +
                 ' was issued to ' + username + ' and written onto their ' +
                 'entry.',
        username: username, certificate: String(done.certificate),
        serialHex: String(done.serialHex),
        validAfter: Number(done.validAfter),
        validBefore: Number(done.validBefore),
        hardwareBound: !!done.hardwareBound };
      if (done.pqcCertificate) {
        out.pqcCertificate = String(done.pqcCertificate);
        out.pqcSerialHex = String(done.pqcSerialHex || '');
      }
      self.sendJson(res, 200, out);
      log.debug("Leaving HardwareTokensApi.issueSsh(). Issued.");
    }).catch(function (e: Json): void {
      log.error(codes.tag('STS-SSHCA-0011') + 'hardware tokens: issuing ' +
                'an SSH certificate threw: ' + ((e && e.message) || e));
      codes.mark(res, 'STS-SSHCA-0011');
      self.sendJson(res, 500, { ok: false, errors: [
        'The SSH certificate could not be issued.'] });
      log.debug("Leaving HardwareTokensApi.issueSsh(). Threw.");
    });
  }

  // THE TWO PIV ACTS (header): `enrol-piv` for the person `username`
  // names, and `recover-key`, which the access-control policy decides.
  /**
   * Answers `enrol-piv` or `recover-key`.
   *
   * @param res - the response
   * @param action - the act
   * @param actor - the token's subject
   * @param body - the request body
   * @param roles - the roles the caller's token carries
   * @param caller - the caller the gate verified, or null
   */
  pivAct(res: Json, action: string, actor: string, body: Json,
         roles: string[], caller: Json): void {
    const { log, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering HardwareTokensApi.pivAct(). " + action);
    const piv = this.deps.loadPivEnrolment();
    const username = String(body.username || '').slice(0, 256);
    Promise.resolve().then(function (): Json {
      return action === 'enrol-piv'
        ? piv.enrol({ username: username, actor: actor, admin: true,
                      profile: String(body.profile || ''),
                      csr: String(body.csr || ''),
                      slotPem: String(body.attestationCertificate || ''),
                      attestationPem: String(body.attestationIssuer || ''),
                      via: 'api:piv' })
        : piv.recover({ username: username, actor: actor, door: 'admin-api',
                        caller: caller || null,
                        serialHex: String(body.serial || ''),
                        roles: roles });
    }).then(function (done: Json): void {
      if (!done || !done.ok) {
        // error-code: none — the act's own code, read off the result
        codes.mark(res, codes.codeOf(done) || 'STS-PIV-0016');
        self.sendJson(res, HardwareTokensApi.statusOf(done,
          action === 'enrol-piv' ? [400, 404, 409, 503]
                                 : [403, 404, 503]),
          { ok: false, errors: (done && done.errors) || ['refused'] });
        log.debug("Leaving HardwareTokensApi.pivAct(). Refused.");
        return;
      }
      if (action === 'enrol-piv') {
        self.sendJson(res, 200, { ok: true,
          message: 'Certificate ' + done.serialHex + ' (' + done.profile +
            ') was issued to ' + username + (done.attested
              ? ' from a verified PIV attestation, on token ' + done.token
              : ', with no attestation') + '.',
          serialHex: done.serialHex, profile: done.profile,
          certificatePem: done.certificatePem, chainPem: done.chainPem,
          attested: !!done.attested, token: String(done.token || '') });
      } else {
        self.sendJson(res, 200, { ok: true,
          message: 'The escrowed key of certificate ' +
            done.record.serialHex + ' of ' + username + ' was recovered.',
          serialHex: done.record.serialHex,
          privateKeyPem: done.privateKeyPem,
          certificatePem: done.certificatePem, chainPem: done.chainPem });
      }
      log.debug("Leaving HardwareTokensApi.pivAct(). Done.");
    }, function (e: any): void {
      if (codes.codeOf(e) === 'STS-CORE-0195') {
        codes.mark(res, 'STS-CORE-0195');
        self.sendJson(res, HttpStatus.FORBIDDEN, { ok: false,
                                                   errors: [e.message] });
        log.debug("Leaving HardwareTokensApi.pivAct(). Whose caller is not " +
                  "known.");
        return;
      }
      log.error(codes.tag('STS-PIV-0016') + 'the ' + action + ' act ' +
                'failed: ' + ((e && e.stack) || e));
      codes.mark(res, 'STS-PIV-0016');
      self.sendJson(res, 500, { ok: false, errors: [
        'The ' + action + ' act could not be completed.'] });
      log.debug("Leaving HardwareTokensApi.pivAct(). Threw.");
    });
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering HardwareTokensApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE + '/hardware-tokens',
        tag: 'Directory', operationId: 'getHardwareTokens',
        mirrors: 'GET /admin/hardware-tokens',
        parameters: [
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256,
                      examples: ['12345678'] },
            description: 'A serial, matched exactly, or a username for ' +
                         'that person\'s tokens; empty for every token.' },
          { name: 'status', in: 'query', required: false,
            schema: { type: 'string', enum: ['', 'active', 'lost',
                                             'shared', 'duplicate'] },
            description: '`active` or `lost`, or `shared` for the devices ' +
                         'more than one person has a credential on (#3168); ' +
                         'empty for every token.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'Which page; a page past the end answers the ' +
                         'last one.' },
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, maximum: 300,
                      examples: [50] },
            description: 'Rows per page, 50 by default and at most 300.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API hardware tokens " +
                    "endpoint.");
          self.view(req.query || {}).then(function (view: Json): void {
            self.sendJson(res, 200, view);
            log.debug("Leaving the management API hardware tokens " +
                      "endpoint.");
          }, function (e: any): void {
            log.error(codes.tag('STS-HWTOKEN-0013') + 'hardware tokens ' +
                      'could not be listed: ' + ((e && e.message) || e));
            codes.mark(res, 'STS-HWTOKEN-0013');
            self.sendJson(res, 500, { ok: false, errors: [
              'The hardware tokens could not be read.'] });
            log.debug("Leaving the management API hardware tokens " +
                      "endpoint. Threw.");
          });
        } },

      // #1955 P4: THE IMPORTED OATH TOKEN INVENTORY, Directory → Hardware
      // tokens' second tab. Never a secret, never a seed file's key.
      { method: 'GET', path: BASE + '/hardware-tokens/oath',
        tag: 'Directory', operationId: 'getOathTokens',
        mirrors: 'GET /admin/hardware-tokens',
        parameters: [
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256,
                      examples: ['987654321'] },
            description: 'A serial, matched exactly, or a username for ' +
                         'the tokens assigned to that person; empty for ' +
                         'every token.' },
          { name: 'status', in: 'query', required: false,
            schema: { type: 'string',
                      enum: ['', 'unassigned', 'assigned', 'retired'] },
            description: '`unassigned`, `assigned` or `retired`; empty ' +
                         'for all three.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'Which page; a page past the end answers the ' +
                         'last one.' },
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, maximum: 300,
                      examples: [50] },
            description: 'Rows per page, 50 by default and at most 300.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API OATH tokens endpoint.");
          self.oathView(req.query || {}).then(function (view: Json): void {
            self.sendJson(res, 200, view);
            log.debug("Leaving the management API OATH tokens endpoint.");
          }, function (e: any): void {
            log.error(codes.tag('STS-OATH-0045') + 'the OATH token ' +
                      'inventory could not be listed: ' +
                      ((e && e.message) || e));
            codes.mark(res, 'STS-OATH-0045');
            self.sendJson(res, 500, { ok: false, errors: [
              'The OATH token inventory could not be read.'] });
            log.debug("Leaving the management API OATH tokens endpoint. " +
                      "Threw.");
          });
        } },

      ApiRows.actions({ method: 'POST',
        route: BASE + '/hardware-tokens/:action',
        tag: 'Directory', mirrors: 'POST /admin/hardware-tokens',
        handler: function (req, res): void {
          log.debug("Entering the management API hardware tokens action.");
          const body = parseBody(req) || {};
          const action = String(req.params.action || '');
          // THE CALLER is the subject of the token the gate verified, never
          // the body's (#1579).
          const caller = res.locals && res.locals.apiCaller;
          const actor = String((caller && caller.name) || '');
          // A RECOVERY OF SOMEBODY'S ESCROWED KEY OWES A RECENT SIGN-IN
          // (the #1955 review), as the holder's own door does
          // (`/account-api`'s `recentAuth`) and as every act that changes
          // how somebody signs in does here (#1538): it hands out a key
          // that reads the person's mail. A program has no person to ask.
          // Unblocking a lost or stolen device (#3147) is held to it too, and
          // so is naming a maker (#3195): it says that a token is not the
          // lost device it could not be told from, which lets it be used.
          if (HardwareTokensApi.RECENT_SIGN_IN.indexOf(action) >= 0 &&
              HardwareTokensApi.signInIsStale(caller)) {
            self.refuseStaleSignIn(req, res, action);
            log.debug("Leaving the management API hardware tokens " +
                      "action. Sign in again.");
            return;
          }
          if (HardwareTokensApi.OATH_ACTIONS.indexOf(action) >= 0) {
            self.oathAction(req, res, action, body, actor);
            log.debug("Leaving the management API hardware tokens " +
                      "action. An OATH act.");
            return;
          }
          if (HardwareTokensApi.YUBI_ACTIONS.indexOf(action) >= 0) {
            self.yubiAction(req, res, action, body, actor);
            log.debug("Leaving the management API hardware tokens " +
                      "action. A YubiKey OTP act.");
            return;
          }
          if (ACTIONS.indexOf(action) < 0) {
            codes.mark(res, 'STS-HWTOKEN-0012');
            self.sendJson(res, 400, { ok: false, errors: [
              'Unknown action "' + action.slice(0, 64) + '". The actions ' +
              'are: ' + ACTIONS.concat(HardwareTokensApi.OATH_ACTIONS)
                .concat(HardwareTokensApi.YUBI_ACTIONS)
                .join(', ') + '.'] });
            log.debug("Leaving the management API hardware tokens " +
                      "action. Unknown.");
            return;
          }
          if (action === 'issue-ssh') {
            self.issueSsh(res, actor, body);
            log.debug("Leaving the management API hardware tokens " +
                      "action. An SSH issuance.");
            return;
          }
          if (action === 'revoke-ssh') {
            self.revokeSsh(res, actor, body);
            log.debug("Leaving the management API hardware tokens " +
                      "action. An SSH revocation.");
            return;
          }
          if (action === 'unblock') {
            self.unblock(res, actor, body);
            log.debug("Leaving the management API hardware tokens " +
                      "action. An unblock.");
            return;
          }
          if (action === 'merge' || action === 'name-maker') {
            self[action === 'merge' ? 'merge' : 'nameMaker'](res, actor,
                                                             body);
            log.debug("Leaving the management API hardware tokens " +
                      "action. A record's.");
            return;
          }
          if (action !== 'lost') {
            self.pivAct(res, action, actor, body,
                        (caller && Array.isArray(caller.roles))
                          ? caller.roles : [], caller);
            log.debug("Leaving the management API hardware tokens " +
                      "action. A PIV act.");
            return;
          }
          // WHO THIS IS FOR WAS VERIFIED HOW (#1504's rule for every act that
          // takes a factor off somebody). The holder's own report, on the
          // portal, is not this act.
          const evidence = String(body.evidence || '').trim().slice(0, 500);
          if (require('../common/mode').requiresEvidenceToClearFactor() &&
              evidence.length < MIN_EVIDENCE_LENGTH) {
            codes.mark(res, 'STS-HWTOKEN-0035');
            self.sendJson(res, HttpStatus.BAD_REQUEST, { ok: false, errors: [
              'Say in `evidence` how the report was verified, in at least ' +
              MIN_EVIDENCE_LENGTH + ' characters: who reported the device, ' +
              'and how you know it was them. It is recorded in the audit ' +
              'log.'] });
            log.debug("Leaving the management API hardware tokens " +
                      "action. No evidence.");
            return;
          }
          Promise.resolve().then(function (): Json {
            const report = { evidence: evidence,
              key: String(body.key || ''), actor: actor,
              via: 'api', initiatingEntity: 'admin',
              reason: String(body.reason || 'lost'),
              username: String(body.username || ''),
              credentialId: String(body.credentialId || '') };
            // A PASSKEY ON A DEVICE THAT GAVE NO SERIAL (#3147) is named
            // by its holder and credential id.
            return report.credentialId && !report.key
              ? self.deps.loadTokens().markPasskeyLost(report)
              : self.deps.loadTokens().markLost(report);
          }).then(function (result: Json): void {
            if (!result.ok) {
              // error-code: none — the act's own code, read off the result
              codes.mark(res, codes.codeOf(result) || 'STS-HWTOKEN-0005');
              self.sendJson(res, HardwareTokensApi.lossStatus(result), {
                ok: false,
                errors: result.errors || [String(result.error || '')] });
              log.debug("Leaving the management API hardware tokens " +
                        "action. Refused.");
              return;
            }
            self.sendJson(res, 200, {
              ok: true,
              message: (result.token.key
                ? 'Hardware token ' + result.token.key
                : 'The passkey\'s device') + ' is reported ' +
                String(body.reason || 'lost') + (result.token.blocked
                  ? ' and blocked in this realm: '
                  : '. Its key is not blocked, because too many were ' +
                    'reported for this person in a year: ') +
                result.retired.length + ' ' +
                'credential(s) retired, ' + result.notRetired.length +
                ' not.' + ((result.recoveryNoted || []).length
                  ? ' A recovery is now pending for ' +
                    result.recoveryNoted.join(', ') + ': their next ' +
                    'sign-in a passkey does not answer is held to the ' +
                    'passkey policy\'s recoveryAssurance.' : '') +
                ((result.token.sameSerial || []).length
                  ? ' The same serial number is also recorded, in use, ' +
                    'under another maker: ' +
                    result.token.sameSerial.join(', ') + '. If it is the ' +
                    'same device, report that one too.' : '') +
                (result.token.sameSerialCheck === 'more'
                  ? ' That number is on more records than were read: ' +
                    'search the list for it.' : '') +
                (result.token.sameSerialCheck === 'unchecked'
                  ? ' Whether another maker\'s device with that serial ' +
                    'number is in use could not be checked just now.' : ''),
              token: result.token,
              // NO ERROR CODE IN THE ANSWER (the root CLAUDE.md's rule): a
              // credential not retired says why in English; its code is on
              // the audit row.
              retired: HardwareTokensApi.withoutCodes(result.retired),
              notRetired: HardwareTokensApi.withoutCodes(result.notRetired)
            });
            log.debug("Leaving the management API hardware tokens " +
                      "action. Lost.");
          }, function (e: any): void {
            log.error(codes.tag('STS-HWTOKEN-0013') + 'the lost-key act ' +
                      'failed: ' + ((e && e.message) || e));
            codes.mark(res, 'STS-HWTOKEN-0013');
            self.sendJson(res, 500, { ok: false, errors: [
              'The hardware token could not be reported lost.'] });
            log.debug("Leaving the management API hardware tokens " +
                      "action. Threw.");
          });
        },
        actions: [
          { action: 'lost', operationId: 'reportHardwareTokenLost' },
          // #3147: a recovered device may be registered again.
          { action: 'unblock', operationId: 'unblockHardwareToken' },
          // #3195: two records of one device.
          { action: 'merge', operationId: 'mergeHardwareTokens' },
          { action: 'name-maker', operationId: 'nameHardwareTokenMaker' },
          // #1955 P4: the imported OATH token inventory.
          { action: 'import-pskc', operationId: 'importPskcSeedFile' },
          { action: 'assign-oath', operationId: 'assignOathToken' },
          { action: 'name-oath-maker', operationId: 'nameOathTokenMaker' },
          { action: 'remove-oath', operationId: 'removeOathToken' },
          { action: 'import-yubiotp', operationId: 'importYubiOtpCsv' },
          { action: 'assign-yubiotp', operationId: 'assignYubiOtp' },
          { action: 'remove-yubiotp', operationId: 'removeYubiOtp' },
          { action: 'ykval-client-add', operationId: 'addYkvalClient' },
          { action: 'ykval-client-remove',
            operationId: 'removeYkvalClient' },
          { action: 'enrol-piv', operationId: 'enrolPivCertificate' },
          { action: 'recover-key', operationId: 'recoverEscrowedPivKey' },
          { action: 'revoke-ssh', operationId: 'revokeUserSshCertificate' },
          { action: 'issue-ssh', operationId: 'issueUserSshCertificate' }
        ] }),

      // #2071: THE IMPORTED YUBIKEY OTP INVENTORY, Directory → Hardware
      // tokens' YubiKey OTP tab and a person's YubiKey OTP sub-tab. Never a
      // key.
      { method: 'GET', path: BASE + '/hardware-tokens/yubiotp',
        tag: 'Directory', operationId: 'getYubiOtpTokens',
        mirrors: 'GET /admin/hardware-tokens',
        parameters: [
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256,
                      examples: ['12345678'] },
            description: 'A serial, matched exactly, or a username for ' +
                         'the YubiKey OTPs on that person\'s entry; empty ' +
                         'for every token.' },
          { name: 'status', in: 'query', required: false,
            schema: { type: 'string',
                      enum: ['', 'unassigned', 'assigned', 'retired'] },
            description: '`unassigned`, `assigned` or `retired`; empty ' +
                         'for all three.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'Which page; a page past the end answers the ' +
                         'last one.' },
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, maximum: 300,
                      examples: [50] },
            description: 'Rows per page, 50 by default and at most 300.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API YubiKey OTP tokens " +
                    "endpoint.");
          self.yubiView(req.query || {}).then(function (view: Json): void {
            self.sendJson(res, 200, view);
            log.debug("Leaving the management API YubiKey OTP tokens " +
                      "endpoint.");
          }, function (e: any): void {
            log.error(codes.tag('STS-YUBIOTP-0035') + 'the YubiKey OTP ' +
                      'inventory could not be listed: ' +
                      ((e && e.message) || e));
            codes.mark(res, 'STS-YUBIOTP-0035');
            self.sendJson(res, 500, { ok: false, errors: [
              'The YubiKey OTP inventory could not be read.'] });
            log.debug("Leaving the management API YubiKey OTP tokens " +
                      "endpoint. Threw.");
          });
        } },

      // A PERSON'S SSH USER CERTIFICATES (the #1955 review, rule 7): which
      // there are and whether each is revoked, never a key.
      { method: 'GET', path: BASE + '/hardware-tokens/ssh-certificates',
        tag: 'Directory', operationId: 'getUserSshCertificates',
        mirrors: 'GET /admin/hardware-tokens',
        parameters: [
          { name: 'username', in: 'query', required: true,
            schema: { type: 'string', maxLength: 256,
                      examples: ['alice'] },
            description: 'The person whose SSH certificates to list.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API SSH certificates " +
                    "endpoint.");
          const username = String((req.query && req.query.username) || '')
            .slice(0, 256);
          Promise.resolve().then(function (): Json {
            return self.deps.loadSshUserCa().certificatesOfPerson(
              require('../common/realms').currentId(), username);
          }).then(function (rows: Json): void {
            self.sendJson(res, 200, { username: username,
                                      certificates: rows || [] });
            log.debug("Leaving the management API SSH certificates " +
                      "endpoint.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-SSHCA-0005') + 'the SSH certificates ' +
                      'could not be listed: ' + ((e && e.message) || e));
            codes.mark(res, 'STS-SSHCA-0005');
            self.sendJson(res, 500, { ok: false, errors: [
              'The SSH certificates could not be read.'] });
            log.debug("Leaving the management API SSH certificates " +
                      "endpoint. Threw.");
          });
        } },


      // A PERSON'S ESCROWED KEY-MANAGEMENT CERTIFICATES (#1955 P2, D7):
      // which there are, never a key.
      { method: 'GET', path: BASE + '/hardware-tokens/escrowed',
        tag: 'Directory', operationId: 'getEscrowedPivKeys',
        mirrors: 'GET /admin/hardware-tokens',
        parameters: [
          { name: 'username', in: 'query', required: true,
            schema: { type: 'string', maxLength: 256,
                      examples: ['alice'] },
            description: 'The person whose escrowed certificates to list.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API escrowed keys endpoint.");
          const username = String((req.query && req.query.username) || '')
            .slice(0, 256);
          let rows: Json[] = [];
          try {
            rows = self.deps.loadPivEnrolment().escrowedOf(username);
          } catch (e) {
            log.error(codes.tag('STS-PIV-0016') + 'escrowed keys could not ' +
                      'be listed: ' + ((e && e.message) || e));
            codes.mark(res, 'STS-PIV-0016');
            self.sendJson(res, 500, { ok: false, errors: [
              'The escrowed keys could not be read.'] });
            log.debug("Leaving the management API escrowed keys endpoint. " +
                      "Threw.");
            return;
          }
          self.sendJson(res, 200, { username: username, escrowed: rows });
          log.debug("Leaving the management API escrowed keys endpoint.");
        } }
    ];
    log.debug("Leaving HardwareTokensApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<HardwareTokensApi>(
  'mgmt-api/hardware_tokens_api',
  () => new HardwareTokensApi(HardwareTokensApi.defaultDeps()),
  HardwareTokensApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The hardware token operations of `/admin-api` (#1955 P1), mirroring
 * Directory → Hardware tokens. It registers no route: the management API
 * spreads `ROUTES` into its table.
 *
 * @namespace
 */
export = {
  HardwareTokensApi: HardwareTokensApi,
  installInstance: (instance: HardwareTokensApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
