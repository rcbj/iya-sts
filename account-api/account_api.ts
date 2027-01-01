// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: account_api.ts
//
// ---------------------------------------------------------------------------
// `/account-api`: THE USER PORTAL'S ONLY DOOR (#568, 2026-10-12).
//
// The portal became a static application in the browser on #568, on the
// admin console's pattern (#446): a PUBLIC client, `sts-user-portal`, that
// signs in with PKCE, holds its tokens in memory bound to a DPoP key it
// cannot export, and draws every page from an answer of this API and sends
// every form here. `rust/DESIGN.md` section 5.2 planned this API as
// `/account-api`; rcbj's decisions on #568 are that it is that, and built on
// the Node service now.
//
// THREE THINGS ARE THIS FILE'S, AND NOTHING ELSE IS:
//
//   * THE GATE. An operation marked `person` takes an OAuth 2.0 access token
//     issued by THIS realm's authorization server to a client that declares
//     `account:manage`, audienced to this realm's `/account-api`, DPoP-bound
//     and presented with its proof, whose sign-on session is still live and
//     whose person is not disabled — and then the access policy is asked,
//     as the server-rendered portal asked it (`user-portal`, `read` or
//     `manage-own`, the owner the subject). **THE PERSON IS THE TOKEN'S
//     SUBJECT AND NOTHING ELSE**: no operation takes a username, an id or a
//     DN naming whose account it acts on — the portal's rule (OWASP A01,
//     `portal/CLAUDE.md`), held now at the API.
//   * THE TABLE. Each operation is contributed by the module that owns the
//     page it is the door of (`PROVIDERS`), declares the zod schemas its
//     query and body are checked against, and names the portal page or form
//     it mirrors — rule 7's twin: a portal control has an operation here.
//     The wrapper checks the schemas before a handler runs, so a handler
//     reads values that already passed them.
//   * THE DOCUMENT. `GET /account-api/openapi.json`, built from the same
//     table by `account_api_spec.ts`, and `GET /account-api`, the index.
//
// AN OPERATION MARKED `link` takes no token: it spends the single-use secret
// of an activation or reset link it carries, exactly as those pages did. One
// marked `public` takes nothing and spends nothing (the index, the document,
// the forgot-password form and the language data a page for nobody is drawn
// in).
//
// PER REALM, as the portal always was: the token is verified with the
// AMBIENT realm's key and must name the ambient realm's issuer and API. A
// person in `acme` has `acme`'s portal and `acme`'s account API, and a token
// from another realm is believed in neither (STS-ACCOUNT-0002).
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import ProtectedFields = require('../common/protected_fields');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import validation = require('../common/validation');
import websecurity = require('../common/websecurity');
import accessGate = require('../common/access_gate');
import i18n = require('../common/i18n');
import PageLocale = require('../common/page_locale');
import TokenStanding = require('../common/token_standing');
import ApprovingActs = require('../common/approving_acts');
import version = require('../common/version');
import mode = require('../common/mode');
import AccountApiSpec = require('./account_api_spec');
import responseChecks = require('../common/response_models');
import cellPeople = require('../common/cell_people');
import ProfilePhoto = require('../common/profile_photo');
// Which directory values the portal draws masked (ASVS 5.0.0 14.2.6). A
// library: the attribute register is reached lazily, at a request.
import SensitiveValues = require('../common/sensitive_values');
// Which pages, tabs and cards the portal draws for this person (#2446).
import PortalOffers = require('../portal/portal_offers');
// What a request may name and hold (#1483): a leaf that registers nothing.
import RequestHeaders = require('../common/request_headers');
import ModelZod = require('../common/model_zod');
// A refusal as a catalog sentence (#2006): the write budget's (#2167).
import Sentence = require('../common/sentence');
import HttpStatus = require('../common/http_status');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountCaller = import('../types/account-api').AccountCaller;
type AccountContext = import('../types/account-api').AccountContext;

// THE CODE OF EACH WAY A REQUEST'S SHAPE IS REFUSED (#1483).
const SHAPE_CODES: Record<string, string> = {
  'unknown-parameter': 'STS-ACCOUNT-0020',
  'wrong-type': 'STS-ACCOUNT-0021',
  header: 'STS-ACCOUNT-0022'
};

/**
 * The account API's base path.
 */
const BASE = '/account-api';
const PORTAL = '/portal';
/**
 * The scope every operation of this API takes.
 */
const SCOPE = 'account:manage';
/**
 * The scope a read takes instead (#2168): what the portal signs in with.
 */
const READ_SCOPE = 'account:read';
/**
 * The portal's client.
 */
const PORTAL_CLIENT = 'sts-user-portal';

// WHO CONTRIBUTES OPERATIONS, in the order the portal's column lists their
// pages. Each module exports `accountOperations(ctx)`; each is required when
// the table is built, which is when the routes are registered — after every
// one of them was built by the composition root.
const PROVIDERS: Array<() => Json> = [
  function () {
    return require('../portal/account_overview');
  },
  function () {
    return require('../portal/portal_sign_ins');
  },
  function () {
    return require('../portal/portal_consents');
  },
  function () {
    return require('../portal/portal_gnap');
  },
  function () {
    return require('../portal/portal_mail');
  },
  // #644: sign-in names, the page after Email.
  function () {
    return require('../portal/portal_pseudonyms');
  },
  // #1328: languages of a name, address, profile or website, the page
  // after sign-in names.
  function () {
    return require('../portal/portal_claim_locales');
  },
  // #604: Resources I own, the section after Your account.
  function () {
    return require('../portal/portal_owned');
  },
  // #1192: Sharing, the section after Resources I own.
  function () {
    return require('../portal/portal_shared');
  },
  function () {
    return require('../portal/account_password');
  },
  function () {
    return require('../portal/account_keys');
  },
  function () {
    return require('../portal/account_mfa');
  },
  function () {
    return require('../portal/account_signing_key');
  },
  function () {
    return require('../portal/portal_certificates');
  },
  function () {
    return require('../portal/portal_app_passwords');
  },
  function () {
    return require('../portal/portal_kerberos');
  },
  function () {
    return require('../portal/portal_delegate');
  },
  function () {
    return require('../portal/portal_self_issued');
  },
  // #589: /portal/wallet, a credential about the person into their wallet.
  function () {
    return require('../portal/portal_wallet');
  },
  function () {
    return require('../portal/portal_devices');
  },
  // #1955 P1: /portal/tokens, the person's hardware tokens, beside devices.
  function () {
    return require('../portal/account_tokens');
  },
  // #1955 P3: SSH user certificates are API operations, not a portal page.
  function () {
    return require('./ssh_user_ca');
  },
  // #1955 P6: /portal/openpgp, the person's OpenPGP key, its Web Key
  // Directory publication and their mail encryption, beside the tokens.
  function () {
    return require('../portal/account_openpgp');
  },
  function () {
    return require('../portal/portal_ciba');
  },
  // #3028: approval tasks, notifications and agent hosts.
  function () {
    return require('../portal/portal_agent_approvals');
  },
  function () {
    return require('../portal/portal_agent_notices');
  },
  function () {
    return require('../portal/portal_agent_hosts');
  },
  function () {
    return require('../portal/portal_agent_delegations');
  },
  function () {
    return require('../portal/portal_agent_sponsorships');
  },
  function () {
    return require('../portal/portal_agent_supervision');
  },
  function () {
    return require('../portal/portal_agent_people');
  },
  function () {
    return require('../portal/portal_agent_accountability');
  },
  function () {
    return require('../portal/portal_agent_evidence');
  },
  // #1180: /portal/access-requests, beside the sign-in requests.
  function () {
    return require('../portal/portal_access_requests');
  },
  // #1204: /portal/access-request, an AuthZEN denial's hosted form and a
  // request's ticket, beside the approvers' page.
  function () {
    return require('../portal/portal_access_request');
  },
  function () {
    return require('../portal/portal_device');
  },
  function () {
    return require('../portal/portal_claim_sources');
  },
  // #565: /portal/connected-accounts, a consumer provider connected to the
  // person's own account.
  function () {
    return require('../portal/portal_connected_accounts');
  },
  function () {
    return require('../portal/account_activation');
  },
  function () {
    return require('../portal/account_reset');
  },
  // #1395: self-service profile, mechanisms, links, deletion, export and
  // sessions. Immediately before the transaction probes, which are not a
  // page of the portal's column.
  function () {
    return require('../portal/portal_registration');
  },
  // #2447: create, status, revoke and the two probes. After the pages: it
  // is not a page of the portal's column.
  function () {
    return require('./account_transactions');
  }
];

interface AccountApiDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: typeof realms;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  validation: typeof validation;
  websecurity: typeof websecurity;
  accessGate: typeof accessGate;
  parseBody(req: Json): Json;
  baseUrlOf(req: Json): string;
  // The modules the gate asks, each reached when a request arrives: they
  // are built later in the require order than this one.
  lazy: {
    stats(): Json;
    jwtAccessToken(): Json;
    opaqueAccessToken(): Json;
    dpop(): Json;
    senderConstraints(): Json;
    mtls(): Json;
    scopePolicy(): Json;
    applications(): Json;
    authn(): Json;
    // The sign-out model (#722), built second to last (23a).
    logout(): Json;
  };
}

/**
 * The account API: the user portal's only door.
 */
class AccountApi {
  /**
   * The API's own version, for the document's `info.version` where the
   * build may not be shown (#2142).
   */
  static readonly API_VERSION = '1';

  private table: AccountOperation[] | null = null;
  // Each operation's declared parameters, built once: the check below runs
  // on every request and the conversion from zod is not free.
  private readonly declared: Map<AccountOperation, Json[]> = new Map();

  /**
   * Builds the API over its dependencies.
   *
   * @param deps - the modules it reads through
   */
  constructor(private readonly deps: AccountApiDeps) {
    deps.log.debug("Entering AccountApi.constructor().");
    deps.log.debug("Leaving AccountApi.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): AccountApiDeps {
    helpers.log.debug("Entering AccountApi.defaultDeps().");
    helpers.log.debug("Leaving AccountApi.defaultDeps().");
    return {
      log: helpers.log, config: config, realms: realms,
      errorCodes: errorCodes, audit: audit, validation: validation,
      websecurity: websecurity, accessGate: accessGate,
      parseBody: helpers.parseBody, baseUrlOf: helpers.baseUrlOf,
      lazy: {
        stats: function () {
          return require('../common/admin_stats');
        },
        jwtAccessToken: function () {
          return require('../oauth-oidc/jwt_access_token');
        },
        // #501. Lazy, for jwtAccessToken's reason: this module loads
        // before oauth2.
        opaqueAccessToken: function () {
          return require('../oauth-oidc/opaque_access_token');
        },
        dpop: function () {
          return require('../oauth-oidc/dpop');
        },
        senderConstraints: function () {
          return require('../oauth-oidc/sender_constraints');
        },
        mtls: function () {
          return require('../oauth-oidc/mtls');
        },
        scopePolicy: function () {
          return require('../common/scope_policy');
        },
        applications: function () {
          return require('../common/applications');
        },
        authn: function () {
          return require('../authn/authn');
        },
        logout: function () {
          return require('../logout/logout');
        }
      }
    };
  }

  // -------------------------------------------------------------------------
  // WHAT A PROVIDER IS HANDED.
  // -------------------------------------------------------------------------
  /**
   * The helpers every operation's provider is handed.
   *
   * @returns the context
   */
  context(): AccountContext {
    const { log, config, validation, errorCodes, audit, websecurity,
            accessGate, baseUrlOf, parseBody } = this.deps;
    const self = this;
    log.debug("Entering AccountApi.context().");
    const ctx: AccountContext = {
      BASE: BASE, PORTAL: PORTAL, log: log, validation: validation,
      errorCodes: errorCodes, audit: audit, websecurity: websecurity,
      accessGate: accessGate, config: config, baseUrlOf: baseUrlOf,
      parseBody: parseBody,
      translatorFor: function (username?: string): Json {
        return self.translatorFor(username || '');
      },
      json: function (res: Json, status: number, body: Json): unknown {
        return self.json(res, status, body);
      },
      refuse: function (res: Json, status: number, code: string,
                        errors: string | string[], extra?: Json): unknown {
        // error-code: none — the code is the caller's, passed in `code`.
        return self.refuse(res, status, code, errors, extra);
      },
      endFactorSessions: function (username: string, factor: Json,
                                   what: string): Json {
        return self.endFactorSessions(username, factor, what);
      },
      // THE SCOPE A CREATE CHALLENGES (#2447). `account:manage` when the
      // named operation is in this table, null when it is not. Not called
      // while operations() is still building the table: that re-enters it.
      operationScopes: function (operationId: string): string[] | null {
        return self.operationScopes(operationId);
      }
    };
    log.debug("Leaving AccountApi.context().");
    return ctx;
  }

  // THE PORTAL'S TRANSLATOR (#539): the portal's own application, so a
  // locale policy profile naming `sts-user-portal` applies, and the person,
  // whose own language ranks above the browser's.
  /**
   * The translator a person's answers are worded in.
   *
   * @param username - the person, or '' for nobody
   * @returns the translator
   */
  translatorFor(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering AccountApi.translatorFor().");
    const t = PageLocale.forPage({ application: PORTAL_CLIENT,
                                   username: String(username || '') });
    log.debug("Leaving AccountApi.translatorFor(). " + t.locale);
    return t;
  }

  // ---------------------------------------------------------------------------
  // THE SESSIONS A CREDENTIAL THE PERSON REMOVED SIGNED IN (#722): ended
  // through the sign-out model's `endFactorSessions()`, for the portal's
  // three removals — a passkey (`account_keys.ts`), the authenticator app
  // and the emailed second factor (`account_mfa.ts`). HERE, on the context,
  // so the three doors share one call, one initiating entity (`user`: the
  // person removed it) and one sentence. The answer's `sentence` is in the
  // person's language and empty when nothing ended. A sign-out model that
  // cannot be loaded ends nothing (STS-PORTAL-0600) and never undoes the
  // removal, which the caller has already written and signalled.
  // ---------------------------------------------------------------------------
  /**
   * Ends the sessions a credential the person just removed signed in.
   *
   * @param username - the person
   * @param factor - what was removed, as `authn.sessionNamesFactor()` names
   *   it
   * @param what - the credential, in a few words, for the audit row
   * @returns `{ ok, sessionsEnded, failed, sentence }`
   */
  endFactorSessions(username: string, factor: Json, what: string): Json {
    const { log, errorCodes, lazy } = this.deps;
    log.debug("Entering AccountApi.endFactorSessions(). " + username);
    let ended: Json = null;
    try {
      ended = lazy.logout().endFactorSessions(username, factor, {
        actor: username, channel: 'http', initiatingEntity: 'user',
        by: username + ' removing ' + what + ' at /portal' });
    } catch (e) {
      log.error(errorCodes.tag('STS-PORTAL-0600') + 'portal: ' + what +
                ' of "' + username + '" was removed and the sessions it ' +
                'signed in could not be ended: ' + ((e && e.stack) || e));
      ended = null;
    }
    const n = Number((ended && ended.sessionsEnded) || 0);
    const t = this.translatorFor(username);
    const sentence = !n ? ''
      : (n === 1 ? t.text('portal.done.sessionsEndedOne')
                 : t.text('portal.done.sessionsEndedMany', { n: n }));
    log.debug("Leaving AccountApi.endFactorSessions(). " + n + " ended.");
    return { ok: !!ended && ended.ok !== false, sessionsEnded: n,
             failed: ended ? Number(ended.failed || 0) : 0,
             sentence: sentence };
  }

  /**
   * Answers JSON, never stored.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the answer
   * @returns nothing
   */
  /**
   * The answer an operation marked `recentAuth` gets in place of its own
   * when the person's sign-in is too old: a 200 that sends the portal to
   * sign in again (#2289). The one place it is built, so that the models
   * that must accept it are held to this shape (`tests/account_step_up_
   * models.js`).
   *
   * @returns `{ ok: false, stepUp: { prompt, maxAge } }`
   */
  stepUpAnswer(): Json {
    const { log } = this.deps;
    log.debug("Entering AccountApi.stepUpAnswer().");
    log.debug("Leaving AccountApi.stepUpAnswer().");
    return { ok: false, stepUp: { prompt: 'login',
                                  maxAge: this.recentAuthSeconds() } };
  }

  // Asks for a new sign-in: the 200 above, or, for an operation marked
  // `recentAuthRefused`, a 403 carrying the same `stepUp`.
  private askSignIn(op: AccountOperation, res: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering AccountApi.askSignIn(). " + op.operationId);
    log.debug("Leaving AccountApi.askSignIn().");
    return op.recentAuthRefused
      ? this.refuse(res, HttpStatus.FORBIDDEN, 'STS-ACCOUNT-0103',
                    'Sign in again to make this change.',
                    { stepUp: this.stepUpAnswer().stepUp })
      : this.json(res, HttpStatus.OK, this.stepUpAnswer());
  }

  // How recent a sign-in must be to change how somebody signs in (#1515, ASVS
  // 5.0.0 7.5.1), in seconds. Zero means it is not asked.
  private recentAuthSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering AccountApi.recentAuthSeconds().");
    log.debug("Leaving AccountApi.recentAuthSeconds().");
    return Number(config.value('account.recentAuthMinutes')) * 60;
  }

  // ---------------------------------------------------------------------------
  // THE PROTECTED FIELDS OVER THE ACCOUNT API (#2971, rcbj 2026-12-19). A
  // person changing a field of their own entry the model marks
  // `@protectedField` (their uid, cn or sn) needs to hold ADMIN_WRITE in the
  // realm, asked when the write is made; `account:manage` is not
  // `admin:write`. The portal's own profile form refuses it in so many words
  // first (`portal/portal_registration.ts`, STS-SREG-0048). Read through a
  // require at the call: the console's roster module is far heavier than
  // this API, and nothing here may move its load.
  // ---------------------------------------------------------------------------
  private writePrincipalFor(caller: AccountCaller | null): any {
    const { log } = this.deps;
    log.debug("Entering AccountApi.writePrincipalFor().");
    const who = caller ? String(caller.username || '') : '';
    const realm = caller ? String(caller.realm || '') : '';
    // An agent, by any party of the token, is held here to what holds it at
    // the management API (#3028): its own client, and what limits it.
    const actor = { name: who, kind: 'person', sub: caller ? caller.sub : '',
      clientId: caller ? caller.clientId : '', realm: realm,
      parties: (caller && caller.parties) || [] };
    log.debug("Leaving AccountApi.writePrincipalFor().");
    return {
      door: 'account-api',
      who: who,
      applicationRefusal: require('../common/agent_stewards')
        .applicationGuard(actor, 'account-api'),
      limits: require('../common/agent_limits').guard(actor),
      holdsAdminWrite: function (): boolean {
        if (!who) {
          return false;
        }
        const held = require('../admin-ui/admin_rbac').rolesOf(who, realm);
        return !!held && held.write === true && held.open !== true;
      }
    };
  }

  // The latest authentication event of the session this token came from.
  private signedInRecently(caller: AccountCaller): boolean {
    const { log } = this.deps;
    log.debug("Entering AccountApi.signedInRecently().");
    const limit = this.recentAuthSeconds();
    // Read through the `Session` concept (#1579), by the session's owner.
    const at = this.deps.lazy.authn()
      .lastAuthenticatedAt((caller as Json).signOn);
    log.debug("Leaving AccountApi.signedInRecently().");
    return limit === 0 ||
      (at > 0 && Date.now() / 1000 - at <= limit);
  }

  // TYPED BY THE OPERATION (#1579): through a handler's response the answer
  // is held to the model's at a literal 2xx status.
  json<R, S extends number>(res: R, status: S,
                            body: IyaApi.AnswerOf<R, S>): unknown;
  json(res: Json, status: number, body: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering AccountApi.json(). " + status);
    // `no-store` on every answer: this is a person's own account, and it is
    // read from a shared browser as often as not.
    res.status(status).set('Cache-Control', 'no-store')
       .type('application/json').send(JSON.stringify(body));
    log.debug("Leaving AccountApi.json().");
    return undefined;
  }

  /**
   * Answers a refusal: `{ ok: false, errors, ...extra }`, with its code
   * recorded.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param code - the error code
   * @param errors - what went wrong
   * @param extra - anything else the answer carries (a `view`, a `stepUp`)
   * @returns nothing
   */
  // error-code: none — the code is the caller's, passed in `code`.
  refuse(res: Json, status: number, code: string, errors: string | string[],
         extra?: Json): unknown {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccountApi.refuse(). " + code);
    errorCodes.mark(res, code);
    const said = Array.isArray(errors) ? errors : [String(errors)];
    log.debug("Leaving AccountApi.refuse().");
    return this.json(res, status, Object.assign({ ok: false, errors: said },
                                                extra || {}));
  }

  // -------------------------------------------------------------------------
  // THE TABLE.
  // -------------------------------------------------------------------------
  /**
   * Every operation: this file's own and every provider's.
   *
   * @returns the table
   */
  operations(): AccountOperation[] {
    const { log } = this.deps;
    log.debug("Entering AccountApi.operations().");
    if (!this.table) {
      const ctx = this.context();
      let rows: AccountOperation[] = this.ownOperations();
      PROVIDERS.forEach(function (load) {
        const mod = load();
        if (mod && typeof mod.accountOperations === 'function') {
          rows = rows.concat(mod.accountOperations(ctx) || []);
        }
      });
      this.table = AccountApiSpec.named(rows);
    }
    log.debug("Leaving AccountApi.operations(). " + this.table.length);
    return this.table;
  }

  /**
   * The scope a transaction create challenges for one operation.
   *
   * `account:manage` when the operation is in the table. Null when it is
   * not, which the registry refuses as an operation that cannot be
   * started, before it looks at the token. Not called while the table is
   * being built.
   *
   * @param operationId - the operation the create names
   * @returns the scopes, or null
   */
  operationScopes(operationId: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AccountApi.operationScopes(). " + operationId);
    const found = this.operations().filter(function (op) {
      return op.operationId === operationId;
    })[0];
    log.debug("Leaving AccountApi.operationScopes(). " +
              (found ? 'found' : 'none'));
    return found ? [SCOPE] : null;
  }

  /**
   * The transaction declaration the index publishes for one operation.
   * Null when the operation is not protected. The registry is required
   * here, at a request, not at load.
   *
   * @param op - the operation
   * @returns `{ type }` or null
   */
  static transactionOf(op: AccountOperation): Json {
    helpers.log.debug("Entering AccountApi.transactionOf().");
    let decl: Json = null;
    try {
      decl = require('../common/transactions').declaration('account',
        op.operationId);
    } catch (err) {
      // A registry that cannot be loaded protects nothing, which is the
      // same answer as an operation that was not decorated.
      helpers.log.debug("Caught in AccountApi.transactionOf(): " +
                        ((err && err.message) || err));
      decl = null;
    }
    const out = decl && (decl.type === 'api' || decl.type === 'navigation')
      ? { type: String(decl.type) } : null;
    helpers.log.debug("Leaving AccountApi.transactionOf().");
    return out;
  }

  /**
   * The document, for the realm the request is in.
   *
   * @param req - the request
   * @returns the OpenAPI document
   */
  document(req: Json): Json {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering AccountApi.document().");
    // OpenAPI requires `info.version`; where the build may not be shown
    // (#2142) it is this API's own, as the reports API's document says.
    const doc = AccountApiSpec.document({
      baseUrl: baseUrlOf(req),
      version: mode.publishesBuildDetail() ? version.load().version :
        AccountApi.API_VERSION });
    log.debug("Leaving AccountApi.document().");
    return doc;
  }

  // THE LANGUAGE DATA a page is drawn with in the browser: the portal's
  // catalogs and the chooser's, along the negotiated chain, and the locales
  // the chooser offers — `PageLocale.consoleData()`'s shape, for this
  // application.
  /**
   * The language data for a person, or for nobody.
   *
   * @param username - the person, or ''
   * @returns `{ negotiated, catalogs, offered }`
   */
  localeData(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering AccountApi.localeData().");
    const t = this.translatorFor(username);
    const portal = i18n.catalogData(t.negotiated, 'portal');
    const chooser = i18n.catalogData(t.negotiated, 'chooser');
    // THE CERTIFICATE DETAILS DIALOG'S WORDS (#2302): the PIV tab opens the
    // console's dialog (`admin-ui/web_certificate_dialog.ts`), which draws
    // from these two catalogs and nothing else of the console's.
    const dialog = i18n.catalogData(t.negotiated, 'consoleCertificateDialog');
    const badge = i18n.catalogData(t.negotiated, 'consolePqcBadge');
    // THE REFUSALS THIS API WORDS AS CATALOG SENTENCES (#2167): only the
    // rate limits' area, not the whole namespace — the portal's other
    // refusals are English (#2006 lists them), and the sign-in screen's
    // hundreds of sentences would only make every page heavier.
    const refusals = i18n.catalogData(t.negotiated, 'refusals');
    const catalogs: Json = {};
    Object.keys(portal.catalogs).forEach(function (tag) {
      const limits: Json = {};
      const all = refusals.catalogs[tag] || {};
      Object.keys(all).forEach(function (key) {
        if (key.indexOf('refusals.limits.') === 0) {
          limits[key] = all[key];
        }
      });
      catalogs[tag] = Object.assign({}, portal.catalogs[tag],
                                    chooser.catalogs[tag] || {},
                                    dialog.catalogs[tag] || {},
                                    badge.catalogs[tag] || {}, limits);
    });
    log.debug("Leaving AccountApi.localeData(). " + t.locale);
    return { negotiated: portal.negotiated, catalogs: catalogs,
             offered: i18n.offered() };
  }

  /**
   * The build, as every page's foot says it: both empty where the build may
   * not be shown (#2142) — a person is not an administrator, and
   * `/account-api/locale` is anybody's.
   *
   * @returns `{ version, buildInfo }`
   */
  versionData(): Json {
    const { log } = this.deps;
    log.debug("Entering AccountApi.versionData().");
    if (!mode.publishesBuildDetail()) {
      log.debug("Leaving AccountApi.versionData(). Not shown.");
      return { version: '', buildInfo: '' };
    }
    const v = version.load();
    log.debug("Leaving AccountApi.versionData().");
    return { version: v.version, buildInfo: version.buildInfo(v) };
  }

  /**
   * This file's own operations: the index, the document, who is signed in
   * and the language data for a page drawn for nobody.
   *
   * @returns the operations
   */
  ownOperations(): AccountOperation[] {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering AccountApi.ownOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: BASE, operationId: 'getIndex', access: 'public',
        handler: function (req, res): unknown {
          return self.json(res, 200, {
            api: 'Iya-STS Account API', document: BASE + '/openapi.json',
            operations: self.operations().map(function (op) {
              return Object.assign({ method: op.method, path: op.path,
                       operationId: op.operationId, tag: op.tag,
                       access: op.access, mirrors: op.mirrors || null,
                       summary: op.summary,
                       // WHICH IDENTIFIER THIS OPERATION REDEEMS (#2447).
                       // Null on every operation that is not protected,
                       // including this index. The portal's helper sends
                       // nothing until a row names a type.
                       transaction: AccountApi.transactionOf(op) },
                // WHAT THE PORTAL MAY FORWARD TO THIS OPERATION (#1483): a
                // page's own query holds names only its address means, and
                // the runtime asks each operation only what it declares.
                op.method === 'GET' ? { query: self.queryNamesOf(op) } : {});
            }) });
        } },
      { method: 'GET', path: BASE + '/openapi.json',
        operationId: 'getOpenApi', access: 'public',
        handler: function (req, res): unknown {
          return self.json(res, 200, self.document(req));
        } },
      // NOT A PAGE'S DOOR, so it mirrors nothing: the Overview's is
      // `/account-api/overview`, and a lookup by `mirrors` must find one.
      { method: 'GET', path: BASE + '/me', operationId: 'getMe', access: 'person',
        handler: async function (req, res,
                           caller: AccountCaller | null): Promise<unknown> {
          const who = caller as AccountCaller;
          return self.json(res, 200, {
            user: { username: who.username, sub: who.sub,
                    name: String((who.session.user || {}).name || ''),
                    email: String((who.session.user || {}).email || ''),
                    // This realm's copy only (#719): the frame's picture.
                    photo: ProfilePhoto.pathFor(who.username) },
            realm: { id: realms.currentId(), prefix: realms.currentPrefix() },
            client: who.clientId, expiresAt: who.expiresAt,
            mode: mode.current(),
            locale: self.localeData(who.username),
            version: self.versionData(),
            // WHICH VALUES THE PORTAL DRAWS MASKED (ASVS 5.0.0 14.2.6), in
            // this realm: read once, before any page is drawn, by
            // `common/web_mask.ts`. Every page's answer still carries the
            // whole value; the person sees their own on Show.
            masking: SensitiveValues.policy(),
            // WHICH PAGES, TABS AND CARDS TO DRAW (#2446, #2452). The
            // column is static; this is how a realm's switches, an
            // administrator's page switches, and a credential the person
            // already holds, reach the browser.
            offers: await PortalOffers.forPerson(who.username) });
        } },
      // AN ANNOUNCEMENT (#1086), collected by every open portal tab. NOT A
      // PAGE'S DOOR either: the banner it feeds is drawn over every page.
      { method: 'GET', path: BASE + '/announcements',
        operationId: 'getAnnouncements', access: 'person',
        query: ModelZod.query('account', 'getAnnouncements'),
        handler: function (req, res, caller: AccountCaller | null,
                           input): unknown {
          const since = Number((input && input.query &&
                                input.query.since) || 0) || 0;
          return self.json(res, 200, Object.assign(
            require('../ssf/ssf_receivers')
              .announcementsFor('user-portal', since),
            // And what waits for this person (#3322).
            { attention: require('../common/attention')
              .of(String((caller && caller.sub) || ''), since) }));
        } },
      { method: 'GET', path: BASE + '/locale', operationId: 'getLocale',
        access: 'public',
        query: ModelZod.query('account', 'getLocale'),
        handler: function (req, res): unknown {
          return self.json(res, 200, { locale: self.localeData(''),
                                       version: self.versionData() });
        } }
    ];
    log.debug("Leaving AccountApi.ownOperations().");
    return rows;
  }

  // -------------------------------------------------------------------------
  // WHAT THE OPERATION DECLARES. The document's own parameter list, the
  // refusal and the portal's query filter all read this one list.
  // -------------------------------------------------------------------------
  /**
   * An operation's declared parameters, once.
   *
   * @param op - the operation
   * @returns the OpenAPI parameter list
   */
  parametersFor(op: AccountOperation): Json[] {
    const { log } = this.deps;
    log.debug("Entering AccountApi.parametersFor().");
    let list = this.declared.get(op);
    if (!list) {
      list = AccountApiSpec.parametersOf(op);
      this.declared.set(op, list);
    }
    log.debug("Leaving AccountApi.parametersFor().");
    return list;
  }

  /**
   * The query names an operation declares.
   *
   * @param op - the operation
   * @returns the names
   */
  queryNamesOf(op: AccountOperation): string[] {
    const { log } = this.deps;
    log.debug("Entering AccountApi.queryNamesOf().");
    const names = this.parametersFor(op).filter(function (p) {
      return p.in === 'query';
    }).map(function (p) {
      return String(p.name);
    });
    log.debug("Leaving AccountApi.queryNamesOf().");
    return names;
  }

  // -------------------------------------------------------------------------
  // THE GATE.
  // -------------------------------------------------------------------------
  /**
   * The access token a request presents, and in which scheme.
   *
   * @param req - the request
   * @returns `{ token, scheme }`, both '' when none is presented
   */
  presentedTokenOf(req: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AccountApi.presentedTokenOf().");
    const said = String((req.headers && req.headers.authorization) || '');
    const matched = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(said);
    log.debug("Leaving AccountApi.presentedTokenOf().");
    return matched ? { token: matched[2], scheme: matched[1].toLowerCase() }
                   : { token: '', scheme: '' };
  }

  // A 401 with its challenge: DPoP, because every token this API takes from
  // the portal's client is DPoP-bound.
  /**
   * Refuses a request with 401 and the challenge.
   *
   * @param res - the response
   * @param code - the error code
   * @param error - the RFC 6750 error, or '' for none presented
   * @param why - the sentence
   * @returns null, so the gate can return it
   */
  unauthorized(res: Json, code: string, error: string, why: string): null {
    const { log } = this.deps;
    log.debug("Entering AccountApi.unauthorized(). " + code);
    res.set('WWW-Authenticate', 'DPoP realm="' + BASE + '"' +
            (error ? ', error="' + error + '"' : '') +
            ', scope="' + SCOPE + '", algs="ES256 PS256 RS256 EdDSA"');
    // error-code: none — the code is the caller's, passed in `code`.
    this.refuse(res, HttpStatus.UNAUTHORIZED, code, why, { error: error ||
                'unauthorized' });
    log.debug("Leaving AccountApi.unauthorized().");
    return null;
  }

  /**
   * Decides who is calling an operation that takes a token, or refuses.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns the caller, or null when the request was answered
   */
  authenticate(req: Json, res: Json, op: AccountOperation):
      AccountCaller | null {
    const { log, realms, accessGate, baseUrlOf, audit } = this.deps;
    const lazy = this.deps.lazy;
    log.debug("Entering AccountApi.authenticate(). " + op.operationId);
    const presentation = this.presentedTokenOf(req);
    if (!presentation.token) {
      log.debug("Leaving AccountApi.authenticate(). Nothing presented.");
      return this.unauthorized(res, 'STS-ACCOUNT-0001', '',
        'This API takes an OAuth 2.0 access token issued to the user ' +
        'portal (`' + PORTAL_CLIENT + '`, scope `' + SCOPE + '`, resource ' +
        baseUrlOf(req) + BASE + '), DPoP-bound, sent as `Authorization: ' +
        'DPoP <token>` with its proof.');
    }
    // VERIFIED WITH THIS REALM'S KEY, and only this realm's: the portal is a
    // person's own account in the realm they are in, and its token comes
    // from that realm's authorization server. Any generation of it (#42).
    let claims: Json = null;
    let opaqueAccess = false;
    try {
      claims = helpers.verifyOwnJws(presentation.token);
    } catch (e) {
      log.debug("Caught in AccountApi.authenticate(): " +
                ((e && e.message) || e));
      claims = null;
    }
    // #501: this API is ambient only. A handle is not tried against the
    // default realm. Expired falls through to the exp check. Revoked is
    // refused here, because that check is "revoked OR disabled" and a
    // revokedAt-only row would pass it.
    if (!claims && presentation.token.indexOf('.') < 0) {
      const found = lazy.opaqueAccessToken().lookup(presentation.token);
      if (found.kind === 'active' ||
          (found.kind === 'inactive' && found.why === 'expired')) {
        claims = found.claims;
        opaqueAccess = true;
      } else if (found.kind === 'inactive' && found.why === 'revoked') {
        log.debug("Leaving AccountApi.authenticate(). Revoked handle.");
        return this.unauthorized(res, 'STS-ACCOUNT-0007', 'invalid_token',
          'That access token has been revoked, or the account it was ' +
          'issued to is disabled.');
      } else if (found.kind === 'unknown' &&
                 lazy.opaqueAccessToken().issuesOpaque()) {
        const limited = lazy.opaqueAccessToken().noteMiss(req);
        if (limited) {
          res.set('Retry-After', String(limited.retryAfterS));
          log.debug("Leaving AccountApi.authenticate(). Too many unknown " +
                    "handles.");
          this.refuse(res, HttpStatus.TOO_MANY_REQUESTS, 'STS-OAUTH-0983',
            'Too many attempts. Wait ' + limited.retryAfterS +
            ' seconds and try again.',
            { error: 'invalid_token' });
          return null;
        }
        log.debug("Leaving AccountApi.authenticate(). Unknown handle.");
        return this.unauthorized(res, 'STS-OAUTH-0980', 'invalid_token',
          'That access token is not valid.');
      }
    }
    if (!claims) {
      log.debug("Leaving AccountApi.authenticate(). Does not verify.");
      return this.unauthorized(res, 'STS-ACCOUNT-0002', 'invalid_token',
        'That access token was not issued by this realm\'s authorization ' +
        'server, or its signature does not verify.');
    }
    const now = Math.floor(Date.now() / 1000);
    if (claims.exp && Number(claims.exp) <= now) {
      log.debug("Leaving AccountApi.authenticate(). Expired.");
      return this.unauthorized(res, 'STS-ACCOUNT-0003', 'invalid_token',
        'That access token expired at ' +
        new Date(Number(claims.exp) * 1000).toISOString() + '.');
    }
    // RFC 9068 SECTION 4, in its order: the type, the issuer, the audience.
    const jwtAccessToken = lazy.jwtAccessToken();
    // An opaque handle has no JOSE header (#501). Issuer and audience
    // still run.
    if (!opaqueAccess) {
      const typ = jwtAccessToken.typOf(presentation.token);
      if (!jwtAccessToken.isAccessTokenType(typ)) {
        log.debug("Leaving AccountApi.authenticate(). Not an access token.");
        return this.unauthorized(res, 'STS-ACCOUNT-0004', 'invalid_token',
          'RFC 9068 section 4: an access token\'s typ header must be ' +
          '"at+jwt", and this token\'s is ' + (typ ? '"' + typ + '"'
                                                    : 'absent') + '.');
      }
    }
    const base = baseUrlOf(req);
    if (!jwtAccessToken.isHostedIssuer(claims.iss, base)) {
      log.debug("Leaving AccountApi.authenticate(). Another issuer.");
      return this.unauthorized(res, 'STS-ACCOUNT-0005', 'invalid_token',
        'RFC 9068 section 4: the iss claim must be an issuer this realm ' +
        'publishes at ' + base + ', and this token names ' +
        JSON.stringify(claims.iss || null) + '.');
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud
      : (claims.aud === undefined || claims.aud === null ? [] : [claims.aud]);
    if (audiences.map(String).indexOf(base + BASE) < 0) {
      log.debug("Leaving AccountApi.authenticate(). Another audience.");
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-ACCOUNT-0006',
        'That access token is for ' + JSON.stringify(claims.aud || null) +
        ', and this API answers to "' + base + BASE + '". Ask the token ' +
        'endpoint with resource=' + base + BASE + '.',
        { error: 'invalid_token' });
      return null;
    }
    // REVOKED, DISOWNED, A DISABLED PERSON, A SIGN-ON SESSION THAT HAS ENDED
    // OR AN AGENT'S DELEGATION THAT HAS (`common/token_standing.ts`): each is
    // a credential that stopped being one.
    if (helpers.subjectIsGone(claims.sub) &&
        require('../common/mode').refusesTokenForGoneSubject()) {
      log.debug("Leaving AccountApi.authenticate(). The subject is gone.");
      return this.unauthorized(res, 'STS-ACCOUNT-0023', 'invalid_token',
        'The person this access token names no longer exists.');
    }
    // `sub` first: it cannot be reassigned and a username can (ASVS 5.0.0
    // 10.3.3).
    const person = String(helpers.nameForSubject(claims.sub) ||
                          claims.username || '');
    // Judged where it was issued, which is this realm: `isHostedIssuer()`
    // above. What cannot be read is not one that says it stands.
    const standing = TokenStanding.refusal(claims,
      String(realms.currentId()));
    if (standing === 'unreadable') {
      log.debug("Leaving AccountApi.authenticate(). Unreadable.");
      this.refuse(res, HttpStatus.SERVICE_UNAVAILABLE, 'STS-ACCOUNT-0102',
        'Whether that access token still stands could not be read. Try ' +
        'again.', { error: 'temporarily_unavailable' });
      return null;
    }
    if (standing === 'session') {
      log.debug("Leaving AccountApi.authenticate(). Session ended.");
      return this.unauthorized(res, 'STS-ACCOUNT-0008', 'invalid_token',
        'That access token was issued on a sign-on session that has since ' +
        'ended, by a sign-out or by running out. Sign in again.');
    }
    if (standing === 'registration') {
      // Its own code and row, as the other two APIs have it (#1395).
      audit.audit({
        action: 'authentication.refused', actor: String(claims.sub || ''),
        errorCode: 'STS-SREG-0014', protocol: 'Account API',
        channel: 'http', target: String(claims.sub || ''),
        summary: 'an account API token was refused: the account it was ' +
                 'issued to has a registration status that blocks ' +
                 'authentication',
        detail: { door: 'account-api' }
      });
    }
    if (standing) {
      log.debug("Leaving AccountApi.authenticate(). " + standing + ".");
      return this.unauthorized(res, standing === 'registration'
        ? 'STS-SREG-0014' : 'STS-ACCOUNT-0007', 'invalid_token',
        'That access token has been revoked, or the account it was issued ' +
        'to is disabled.');
    }
    // ABOUT SOMEBODY THIS SERVICE DID NOT VERIFY: every operation here acts
    // as the person the token names, so in product none takes one.
    if (TokenStanding.unverifiedRefused(claims,
                                        String(realms.currentId()))) {
      log.debug("Leaving AccountApi.authenticate(). An unverified subject.");
      return this.unauthorized(res, 'STS-ACCOUNT-0104', 'invalid_token',
        'That access token was issued about somebody its issuer did not ' +
        'verify (sts_unverified_subject). Sign in, and use the token that ' +
        'sign-in is answered with.');
    }
    // The session it stood on just now, in the same turn: the register holds
    // the row it was answered from.
    const sid = String(lazy.stats().sessionIdOfJti(
      String(claims.jti || '')) || '');
    // RFC 8705 SECTION 3.1: a certificate-bound token only on a connection
    // made with its certificate.
    const mtls = lazy.mtls();
    const certificateProblem = mtls.checkBinding(claims, req, true);
    if (certificateProblem) {
      log.debug("Leaving AccountApi.authenticate(). Certificate binding.");
      return this.unauthorized(res, 'STS-ACCOUNT-0009', 'invalid_token',
        certificateProblem.description);
    }
    // RFC 9449 SECTION 7: a token carrying `cnf.jkt` only with a proof by
    // that key, and never as a Bearer token.
    const dpop = lazy.dpop();
    const boundJkt = dpop.jktOf(claims);
    let proofOk = false;
    if (boundJkt) {
      if (presentation.scheme !== 'dpop') {
        log.debug("Leaving AccountApi.authenticate(). Bound, sent as Bearer.");
        return this.unauthorized(res, 'STS-ACCOUNT-0010', 'invalid_token',
          'That access token is DPoP-bound (it carries cnf.jkt), so it must ' +
          'be sent as "Authorization: DPoP <token>" with a DPoP proof.');
      }
      const checked = dpop.verifyProof(req.headers['dpop'], {
        htm: req.method, htu: dpop.htuOf(req),
        accessToken: presentation.token, expectedJkt: boundJkt, req: req });
      if (!checked.ok) {
        if (checked.needNonce) {
          res.set('DPoP-Nonce', dpop.issueNonce());
          res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
          log.debug("Leaving AccountApi.authenticate(). Nonce wanted.");
          this.refuse(res, HttpStatus.UNAUTHORIZED, checked.errorCode ||
                      'STS-ACCOUNT-0011',
                      checked.description, { error: 'use_dpop_nonce' });
          return null;
        }
        log.debug("Leaving AccountApi.authenticate(). Proof refused.");
        return this.unauthorized(res, checked.errorCode || 'STS-ACCOUNT-0011',
                                 'invalid_dpop_proof', checked.description);
      }
      proofOk = true;
    }
    // THE PORTAL AS A PUBLIC CLIENT IS DPoP-BOUND, ALWAYS (#568, the
    // console's #446 rule): `sender_constraints.js` names both clients. And
    // #34's two settings, asked of this door as of every other.
    const senderConstraints = lazy.senderConstraints();
    const issuedTo = String(claims.client_id || '');
    let entry: Json = {};
    try {
      entry = lazy.applications().clientConfigOf(issuedTo) || {};
    } catch (e) {
      log.debug("Caught in AccountApi.authenticate(): " +
                ((e && e.message) || e));
      entry = {};
    }
    const clientBound = senderConstraints.dpopBoundPublicClient(
      issuedTo, entry.token_endpoint_auth_method);
    const required = senderConstraints.accessTokenRefusal({
      where: 'the account API', clientBound: clientBound,
      boundJkt: boundJkt, proofOk: proofOk,
      boundThumbprint: mtls.boundThumbprintOf(claims),
      certificate: !!mtls.peerCertificate(req),
      certificateMatches: !!mtls.boundThumbprintOf(claims) &&
        mtls.peerVerified(req) &&
        mtls.presentedThumbprint(req) === mtls.boundThumbprintOf(claims),
      mtlsAvailable: mtls.available() });
    if (required) {
      log.debug("Leaving AccountApi.authenticate(). Sender constraint.");
      return this.unauthorized(res, required.errorCode, required.error,
                               required.description);
    }
    // A PERSON'S TOKEN, never a client's own: this API is about somebody's
    // account, and a client on client_credentials has none.
    if (!person || String(claims.sub || '') === issuedTo) {
      log.debug("Leaving AccountApi.authenticate(). No person.");
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-ACCOUNT-0012',
        'That access token names no person: this API acts on the signed-in ' +
        'person\'s own account, and a token a client holds for itself ' +
        'has none.', { error: 'forbidden' });
      return null;
    }
    const carried = String(claims.scope || '').split(/\s+/).filter(Boolean);
    // `account:manage`, or a narrower scope THIS operation names instead
    // (the #1955 review, `ssh:certificate`): the first one the token
    // carries is the one the client must still declare.
    // AND ON A READ, `account:read` (#2168, ASVS 5.0.0 10.2.3): the portal
    // signs in with it and asks a second authorization for `account:manage`
    // the first time it writes. Never on any other method, so a read token
    // changes nothing; `account:manage` still reaches every operation, so a
    // token or a client from before is answered as it was.
    // A POST marked `acceptsReadScope` is a read at this gate only (#2447):
    // create, so a read token can ask for an identifier and then be
    // challenged for the scope the named operation takes. Every other POST
    // still requires `account:manage` or a scope that operation names.
    const reading = req.method === 'GET' || req.method === 'HEAD' ||
      !!(op as Json).acceptsReadScope;
    const accepted = [SCOPE].concat(Array.isArray((op as Json).scopes)
      ? (op as Json).scopes.map(String) : [])
      .concat(reading ? [READ_SCOPE] : []);
    const used = accepted.filter(function (one: string): boolean {
      return carried.indexOf(one) >= 0;
    })[0] || '';
    if (!used) {
      log.debug("Leaving AccountApi.authenticate(). No account:manage.");
      res.set('WWW-Authenticate', 'DPoP error="insufficient_scope", scope="' +
              accepted.join(' ') + '"');
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-ACCOUNT-0013',
        'That access token does not carry "' + SCOPE + '", which every ' +
        'operation of this API takes' + (accepted.length > 1
          ? ' (or here "' + accepted.slice(1).join('", "') + '")' : '') +
        '.', { error: 'insufficient_scope' });
      return null;
    }
    // THE CLIENT MUST STILL DECLARE IT (#110's rule, asked again on every
    // call): an allowance taken off a client stops the tokens it holds.
    if (!lazy.scopePolicy().declares(issuedTo, used)) {
      log.debug("Leaving AccountApi.authenticate(). Undeclared.");
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-ACCOUNT-0014',
        'The client this token was issued to, ' + JSON.stringify(issuedTo) +
        ', no longer holds a delegated permission grant of "' + used +
        '" (urn:sts:account-api:' +
        used + ' on sts-account-api, #1141).',
        { error: 'forbidden' });
      return null;
    }
    // AND THE POLICY (OWASP A01, decided by the PDP), as the portal asked it:
    // the owner is the subject, written as a comparison of two attributes so
    // a deployment that wants a helpdesk role adds a rule rather than code.
    const signOn = sid ? lazy.authn().sessionById(sid) : null;
    const answer = accessGate.check({
      resource: accessGate.RESOURCE.PORTAL,
      action: op.action ||
        (op.method === 'GET' ? accessGate.ACTION.READ
                             : accessGate.ACTION.MANAGE_OWN),
      subject: { name: person, authenticated: true, sessionId: sid || null },
      owner: person,
      context: { method: req.method, path: req.originalUrl || req.url }
    });
    if (!answer.allowed) {
      log.info('account-api: the access policy refused ' + req.method + ' ' +
               (req.originalUrl || req.url) + ' for ' + person + '. ' +
               answer.why);
      log.debug("Leaving AccountApi.authenticate(). Policy refused.");
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-ACCOUNT-0015',
        'The access policy refused this request. ' + answer.why,
        { error: 'forbidden' });
      return null;
    }
    const user = (signOn && signOn.user) || {};
    const caller: AccountCaller = {
      username: person,
      sub: String(claims.sub || ''),
      realm: realms.currentId(),
      clientId: issuedTo,
      unverified: TokenStanding.unverified(claims),
      delegated: !!(claims.act || claims.relationshipId || claims.sts_agent),
      // Every other party its token names, for the two rules about an agent.
      parties: require('../common/agents').Agents.partiesOf(claims),
      scopes: carried,
      expiresAt: claims.exp ? Number(claims.exp) : null,
      sessionId: sid,
      // THE TOKEN'S jti (#2447): the registry resolves the sign-on session
      // from it and binds every identifier to that session. `sid` above is
      // that resolution already done. An empty jti is no session, and
      // create writes nothing.
      jti: String(claims.jti || ''),
      signOn: signOn,
      // THE SESSION A MOVED HANDLER READS, in the server-rendered portal's
      // shape: the SIGN-ON session's id, which is what CSRF bound to there
      // and what a risk answer or a CIBA approval names.
      session: { id: sid, authenticated: true,
                 expires: signOn ? signOn.expires : null,
                 risk: signOn ? signOn.risk : null,
                 user: Object.assign({}, user, {
                   username: person, sub: String(claims.sub || '') }) }
    };
    // FOR AN AUDIT ROW: who the HTTP row names (`common/audit.js` reads it).
    res.locals.accountCaller = caller;
    log.debug("Leaving AccountApi.authenticate(). " + person);
    return caller;
  }

  // -------------------------------------------------------------------------
  // THE ROUTES.
  // -------------------------------------------------------------------------
  /**
   * The fields a body carries that its operation's schema does not declare:
   * none where the schema is not an object or admits any member.
   *
   * @param schema - the operation's zod body schema
   * @param body - the parsed body
   * @returns the unknown field names, sorted
   */
  static unknownFields(schema: Json, body: Json): string[] {
    helpers.log.debug("Entering AccountApi.unknownFields().");
    const shape = schema && schema.shape;
    const def = schema && schema._zod && schema._zod.def;
    if (!shape || typeof shape !== 'object' || (def && def.catchall &&
        def.catchall._zod && def.catchall._zod.def &&
        def.catchall._zod.def.type !== 'never')) {
      helpers.log.debug("Leaving AccountApi.unknownFields(). Not a closed " +
                        "object.");
      return [];
    }
    const unknown = Object.keys(body && typeof body === 'object' ? body : {})
      .filter(function (name) {
        return !Object.prototype.hasOwnProperty.call(shape, name);
      }).sort();
    helpers.log.debug("Leaving AccountApi.unknownFields().");
    return unknown;
  }

  /**
   * Runs one operation: the gate where it takes a token, the query and body
   * checked against its schemas, then its handler.
   *
   * @param op - the operation
   * @param req - the request
   * @param res - the response
   * @returns what the handler returns
   */
  async run(op: AccountOperation, req: Json, res: Json): Promise<unknown> {
    const { log, validation, parseBody } = this.deps;
    log.debug("Entering AccountApi.run(). " + op.operationId);
    let caller: AccountCaller | null = null;
    if (op.access === 'person') {
      caller = this.authenticate(req, res, op);
      if (!caller) {
        log.debug("Leaving AccountApi.run(). Refused at the gate.");
        return undefined;
      }
      // The audit row names who the token says this is (#1537).
      // This API believes this realm's tokens only.
      res.locals.apiCaller = { name: (caller as Json).username,
                               realm: this.deps.realms.currentId() };
      if (op.recentAuth && !this.signedInRecently(caller)) {
        log.debug("Leaving AccountApi.run(). Sign in again.");
        return this.askSignIn(op, res);
      }
      if (op.method !== 'GET' && await this.overWriteBudget(req, res,
                                                             caller, op)) {
        log.debug("Leaving AccountApi.run(). Over the write budget.");
        return undefined;
      }
    }
    // WHAT THE REQUEST NAMES AND HOLDS (#1483, `/admin-api`'s #1476 rule):
    // a query name the operation does not declare, a value its declared type
    // does not hold and a custom header nobody defined are each a 400, asked
    // after the gate, so a request with no token learns nothing of the table,
    // and before the zod schema, whose non-strict object would drop the name.
    const shape = RequestHeaders.checkRequest(this.parametersFor(op),
      req.query || {}, req.headers || {});
    if (!shape.ok) {
      log.debug("Leaving AccountApi.run(). Refused its shape: " +
                shape.problem + ".");
      // error-code: none — the code is SHAPE_CODES's, by the kind of refusal
      return this.refuse(res, HttpStatus.BAD_REQUEST, SHAPE_CODES[String(shape
        .problem)],
                         String(shape.sentence));
    }
    // Untyped here: the handler it is handed to is any operation's, and is
    // typed by its own (#1579).
    const input: Json = { query: req.query || {}, body: {} };
    if (op.query) {
      const asked = validation.check(req, 'query', op.query);
      if (!asked.ok) {
        log.debug("Leaving AccountApi.run(). Query refused.");
        return this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-ACCOUNT-0016',
                           asked.detail || 'The query did not validate.');
      }
      input.query = asked.value;
    }
    if (op.method !== 'GET') {
      // THE MEDIA TYPE IS EXACT, AND ASKED OF EVERY BODY-CARRYING REQUEST
      // (2026-10-12), `/authn-api`'s test: `application/json`, with or
      // without parameters. It matched /json/i anywhere, and only where the
      // operation declared a body that was non-empty, so a page on another
      // site could reach an operation that takes no token (an activation, a
      // reset, a forgotten password) with a CORS-safelisted
      // `text/plain; x=json` and no preflight. A request with no body at
      // all sends no type and is not refused for it.
      const type = String((req.headers && req.headers['content-type']) || '');
      const sent = req.body !== undefined && req.body !== null &&
        (typeof req.body === 'string' ? req.body.length > 0
          : (Buffer.isBuffer(req.body) ? req.body.length > 0
            : Object.keys(req.body).length > 0));
      if ((type || sent) && !/^application\/json\s*(;|$)/i.test(type)) {
        log.debug("Leaving AccountApi.run(). Not JSON.");
        return this.refuse(res, HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                           'STS-ACCOUNT-0017',
          'This API takes a JSON request body (Content-Type: ' +
          'application/json).');
      }
      const parsed = parseBody(req) || {};
      if (op.body) {
        // A FIELD THE OPERATION DOES NOT TAKE IS REFUSED, NOT DROPPED
        // (2026-10-12), as `/authn-api`, `/gnap-api` and `/admin-api` refuse
        // one: a caller that sends a field it believes does something must
        // be told it does nothing. Asked of the operation's declared object
        // shape; a schema that is not an object, or one that admits any
        // member (`passthrough`), is left to itself.
        const unknown = AccountApi.unknownFields(op.body, parsed);
        if (unknown.length) {
          log.debug("Leaving AccountApi.run(). An unknown field.");
          return this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-ACCOUNT-0018',
            'body: ' + unknown.map(function (name) {
              return '"' + name + '"';
            }).join(', ') + (unknown.length === 1 ? ' is not a field'
                                                  : ' are not fields') +
            ' this operation takes.');
        }
        const checked = validation.checkParsed(parsed, 'body', op.body);
        if (!checked.ok) {
          log.debug("Leaving AccountApi.run(). Body refused.");
          return this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-ACCOUNT-0018',
                             checked.detail || 'The body did not validate.');
        }
        input.body = checked.value;
      } else {
        input.body = parsed;
      }
    }
    // NOBODY APPROVES ON A TOKEN ABOUT SOMEBODY NOT VERIFIED, in any mode:
    // what an approval leaves behind says nothing of the token it was given
    // on (`common/approving_acts.ts`). Before the identifier is redeemed.
    if (caller && caller.unverified &&
        ApprovingActs.approves('account', op.operationId, input.body)) {
      log.debug("Leaving AccountApi.run(). An unverified subject approves " +
                "nothing.");
      return this.refuse(res, HttpStatus.FORBIDDEN, 'STS-ACCOUNT-0105',
        'That access token was issued about somebody its issuer did not ' +
        'verify (sts_unverified_subject), and nothing is approved on one. ' +
        'Sign in to approve it.', { error: 'forbidden' });
    }
    if (op.recentAuthFor && op.recentAuthFor(input.body) &&
        !this.signedInRecently(caller as AccountCaller)) {
      log.debug("Leaving AccountApi.run(). Sign in again for that act.");
      return this.askSignIn(op, res);
    }
    // AFTER THE BODY IS ACCEPTED (#2447): a schema refusal does not redeem
    // the identifier. A protected operation that is not redeemed does not
    // run. An operation that is not protected is unchanged.
    if (!await this.redeemIfProtected(op, req, res, caller)) {
      log.debug("Leaving AccountApi.run(). Transaction refused.");
      return undefined;
    }
    try {
      // WHO IS WRITING (#2971): the signed-in person, for the directory's
      // protected-field question at every write the operation makes.
      const out = await ProtectedFields.as(
        this.writePrincipalFor(caller), function () {
          // An operation on agents, whose people may be homed in other
          // cells (#3259).
          return !/\/agent/.test(op.path)
            ? op.handler(req, res, caller, input)
            : cellPeople.about(req, res, input, function () {
              return op.handler(req, res, caller, input);
            });
        });
      log.debug("Leaving AccountApi.run().");
      return out;
    } catch (e) {
      log.error(errorCodes.tag('STS-ACCOUNT-0019') + 'account-api: ' +
                op.operationId + ' threw: ' + ((e && e.stack) || e));
      if (!res.headersSent) {
        this.refuse(res, HttpStatus.INTERNAL_SERVER_ERROR, 'STS-ACCOUNT-0019',
                    'That could not be done: the service failed.');
      }
      log.debug("Leaving AccountApi.run(). Threw.");
      return undefined;
    }
  }

  /**
   * Redeems a protected operation, or lets an unprotected one through.
   * False means the refusal is already sent. The registry is required
   * here, at the request.
   *
   * @param op - the operation
   * @param req - the request
   * @param res - the response
   * @param caller - who the gate accepted, or null
   * @returns whether the handler may run
   */
  async redeemIfProtected(op: AccountOperation, req: Json, res: Json,
                          caller: AccountCaller | null): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering AccountApi.redeemIfProtected(). " + op.operationId);
    let tx: Json = null;
    try {
      tx = require('../common/transactions');
    } catch (err) {
      // The module not loading is the registry not being there. Fail
      // closed rather than run a protected operation with nothing redeemed.
      log.debug("Caught in AccountApi.redeemIfProtected(): " +
                ((err && err.message) || err));
      // The registry's refusal, held to the `default` model (#2491).
      res.locals.transactionRefusal = true;
      this.refuse(res, HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try the same ' +
        'identifier again.', { error: 'transaction_unavailable' });
      log.debug("Leaving AccountApi.redeemIfProtected(). Not loaded.");
      return false;
    }
    const self = this;
    const allowed = await tx.enforce({
      document: 'account', operationId: op.operationId, method: req.method,
      req: req, res: res, caller: caller,
      refuse: function (response: Json, status: number, code: string,
                        errors: string[], extra: Json): unknown {
        // error-code: none — the code is the registry's, passed in `code`.
        return self.refuse(response, status, code, errors, extra);
      }
    });
    log.debug("Leaving AccountApi.redeemIfProtected(). " + allowed);
    return !!allowed;
  }

  // -------------------------------------------------------------------------
  // THE WRITE BUDGET OF ONE PERSON (#2167, ASVS 5.0.0 2.4.2). Every operation
  // that takes a token and is not a GET changes the person's own account,
  // except a POST marked `readsOnly` (#2447, the transaction status) —
  // a profile edit, a credential enrolled or removed, a consent withdrawn, a
  // device changed — and until this each was bounded only by the ceiling
  // on one ADDRESS (`common/request_budget.ts`). So they count, after the
  // gate has proved who is calling, in a bucket keyed by the token's
  // subject in this realm (`websecurity.subjectActShared()`), of
  // `account.writesPerSubject` in `account.writeWindowS`, and no more than
  // `account.burstWritesPerSubject` in `account.burstWindowS` (ASVS 5.0.0
  // 2.4.2's human timing: the window budget alone could be spent in one
  // burst). A GET is not
  // counted: reading one's own account stays under the address ceiling
  // only, and a person over the write budget can still see their account.
  // The refusal is a 429 with Retry-After, and its sentence is a catalog
  // message the portal draws in its own language (#2006).
  // -------------------------------------------------------------------------
  /**
   * Counts a write against its person's budget, and refuses one over it.
   *
   * @param req - the request
   * @param res - the response
   * @param caller - who the token names
   * @param op - the operation, when the caller has it; omitted still counts
   * @returns a promise of true when the request was refused
   */
  async overWriteBudget(req: Json, res: Json, caller: AccountCaller,
                        op?: AccountOperation): Promise<boolean> {
    const { log, config, websecurity } = this.deps;
    log.debug("Entering AccountApi.overWriteBudget().");
    // A POST MARKED readsOnly IS NOT A WRITE (#2447): status does not
    // change the account and does not count. The argument is optional
    // because a caller that has not been given the operation still counts,
    // which is what every write was.
    if (op && op.readsOnly === true) {
      log.debug("Leaving AccountApi.overWriteBudget(). A read.");
      return false;
    }
    const counted = await websecurity.subjectActShared('account-write', req,
      String(caller.realm || '') + '|' + String(caller.sub || ''),
      Number(config.value('account.writesPerSubject')),
      Number(config.value('account.writeWindowS')), 'STS-ACCOUNT-0024',
      { most: Number(config.value('account.burstWritesPerSubject')),
        windowS: Number(config.value('account.burstWindowS')) });
    if (counted.ok) {
      log.debug("Leaving AccountApi.overWriteBudget(). Within it.");
      return false;
    }
    const said = counted.said ||
      Sentence.say('refusals.limits.tooManyActs',
                   { seconds: counted.retryAfterS || 1 });
    res.set('Retry-After', String(counted.retryAfterS || 1));
    this.refuse(res, HttpStatus.TOO_MANY_REQUESTS, 'STS-ACCOUNT-0024',
                [String(said)],
                { messages: Sentence.messagesOf([said]) });
    log.debug("Leaving AccountApi.overWriteBudget(). Refused.");
    return true;
  }

  // ---------------------------------------------------------------------------
  // THE ACCOUNT API IS SERVED AT THE PERSON'S HOME (#98), as the portal was:
  // it manages a person's own entry, which only their home cell holds. The
  // person is the token's — its claims READ here only to route, never
  // trusted: the home cell verifies the token as any cell would — or, on an
  // operation that takes none, the person an activation, reset or
  // verification link names. Relayed whole, before the gate, so nothing is
  // read or spent in the wrong cell. `common/cell_placement.ts` is the table.
  // ---------------------------------------------------------------------------
  /**
   * Relays an account API request to the home cell of its person.
   *
   * @param req - the request
   * @param res - the response
   * @returns a promise of true when the request was relayed
   */
  async placeRequest(req: Json, res: Json): Promise<boolean> {
    const { log, realms, parseBody } = this.deps;
    log.debug("Entering AccountApi.placeRequest().");
    const cells = require('../common/cells');
    if (!cells.isMulti() || req.stsCellRelay) {
      log.debug("Leaving AccountApi.placeRequest(). Here.");
      return false;
    }
    const placement = require('../common/cell_placement');
    let named = '';
    const token = this.presentedTokenOf(req).token;
    const parts = String(token || '').split('.');
    if (parts.length === 3) {
      try {
        const claims = JSON.parse(Buffer.from(parts[1], 'base64url')
                                    .toString('utf8'));
        named = String(helpers.nameForSubject(claims.sub) ||
                       claims.username || '');
      } catch (e) {
        // Not a JWT this cell can read: answered here, where the gate says
        // why it is no token.
        log.debug("Caught in AccountApi.placeRequest(): " +
                  ((e && e.message) || e));
        named = '';
      }
    }
    if (!named) {
      const body = String(req.method || 'GET') === 'POST'
        ? (parseBody(req) || {}) : {};
      named = String((req.query && req.query.user) || body.user || '').trim();
    }
    log.debug("Leaving AccountApi.placeRequest(). " +
              (named ? 'Placed by its person.' : 'Nobody named.'));
    return named ? placement.relayToHome(req, res, realms.currentId(), 'name',
                                         named, 'account-api')
                 : false;
  }

  /**
   * Registers every operation of the table as an express route.
   *
   * @param app - the shared express app
   * @returns nothing
   */
  registerRoutes(app: Json): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AccountApi.registerRoutes().");
    // EVERY ANSWER IS HELD TO ITS MODEL (#1353), this one's first of all:
    // before the placement relays anything and before the gate refuses.
    responseChecks.install(app, BASE, function () {
      return AccountApiSpec.document({});
    }, AccountApiSpec.refusalSchema());
    app.use(BASE, function (req: Json, res: Json, next: () => void) {
      log.debug("Entering the account API's cell placement.");
      self.placeRequest(req, res).then(function (relayed) {
        log.debug("Leaving the account API's cell placement. " +
                  (relayed ? 'Relayed.' : 'Here.'));
        if (!relayed) {
          next();
        }
      }, function (e) {
        log.debug("Caught in the account API's cell placement: " +
                  ((e && e.message) || e));
        next();
      });
    });
    this.operations().forEach(function (op) {
      const route = function (req: Json, res: Json): unknown {
        return self.run(op, req, res);
      };
      if (op.method === 'GET') {
        app.get(op.path, route);
      } else {
        app.post(op.path, route);
      }
    });
    log.debug("Leaving AccountApi.registerRoutes(). " +
              this.operations().length + " operation(s).");
  }

  /**
   * The paths this API answers, for `sts_metadata.ts`.
   *
   * @returns the paths
   */
  paths(): string[] {
    const { log } = this.deps;
    log.debug("Entering AccountApi.paths().");
    const out: string[] = [];
    this.operations().forEach(function (op) {
      if (out.indexOf(op.path) < 0) {
        out.push(op.path);
      }
    });
    log.debug("Leaving AccountApi.paths().");
    return out;
  }
}

const slot = new InstanceSlot<AccountApi>(
  'account-api/account_api',
  () => new AccountApi(AccountApi.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The account API, `/account-api`: the user portal's only door (#568).
 * @namespace
 */
export = {
  AccountApi: AccountApi,
  BASE: BASE,
  SCOPE: SCOPE,
  READ_SCOPE: READ_SCOPE,
  installInstance: (instance: AccountApi): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  registerRoutes: slot.forward('registerRoutes'),
  operations: slot.forward('operations'),
  stepUpAnswer: slot.forward('stepUpAnswer'),
  document: slot.forward('document'),
  paths: slot.forward('paths')
};
