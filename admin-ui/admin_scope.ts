// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_scope.ts
//
// ---------------------------------------------------------------------------
// WHAT A REALM ADMINISTRATOR MAY NOT REACH (2026-09-14, ticket #32).
//
// A trust realm has an administrator roster of its own since #32 — its own
// `cn=admin-read`, `cn=admin-write` and `cn=security-admin` — beside the
// DEFAULT realm's, which is
// the SERVICE roster and administers everything. rcbj's rule for the realm
// roster is that its members are CONFINED to their realm: every page and action
// about the realm they signed in through, and nothing that belongs to the whole
// process.
//
// **THIS FILE IS THE ONE PLACE THAT LINE IS DRAWN**, for the console and the
// management API alike. `admin-core/admin_views.ts`'s `gateStateFor()` decides
// WHO holds which authority; this decides WHAT a realm authority may not touch.
// A second copy of either half is how the console and `/admin-api` would
// come to disagree about what a realm administrator can do, which is rule 7's
// subject read as a security property.
//
// Three kinds of thing are service-wide, and each is a table below:
//
//   * PAGES whose subject is the process — the store, the database, the secret
//     store, TLS and its client-certificate truststore, the directory's
//     sockets, the API explorer, the embedded debugger. Refused whatever the
//     method, and hidden from the navigation.
//   * ACTIONS on a realm-scoped page that reach past the realm — creating or
//     removing a realm, editing another realm's row, replacing the service Root
//     or the process branch, exporting the TLS listener's private key.
//   * SETTINGS a realm administrator may not write, wherever the form that
//     posts them is drawn. `config.setOverride()` sends a write for a row a
//     realm may not carry to the PROCESS-WIDE map even while a realm is
//     ambient, so a Save on `/realm/acme/admin/config` would otherwise change
//     the process; and a handful of rows a realm may carry still name the
//     whole service (the console's own roles, the management API's gate, file
//     paths and listener addresses).
//
// **A LIBRARY** (rule 3): no route, and it requires only `config.js` and the
// logger, neither of which requires it.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `AdminScope` takes the logger and the two `config` readers it asks
// through its constructor. The three tables of names stay module constants,
// exported as static members; the two tables of RULES are built in the
// constructor, because each rule logs through the instance's logger.
//
// R2 (#50): the composition root (`common/protocol_stack.ts`) builds the
// instance and installs it; this module builds none of its own. It still
// exports every name it did, as FACADES that forward to that instance, for
// `admin-ui/admin.ts`, `mgmt-api/admin_api.ts` and the test. A process
// without the root builds a default instance at load, as loading this module
// always did.
// ---------------------------------------------------------------------------


import helpers = require('../common/helpers');
import config = require('../common/config');
import InstanceSlot = require('../common/instance_slot');
import SecurityOperations = require('../common/security_operations');

// What a gate state is, as far as this file reads one: `gateStateFor()`'s
// answer in `admin-core/admin_views.ts`.
interface ScopeState {
  authority?: string;
  identityRealm?: string;
  [other: string]: any;
}

// What `refusalFor()` answers when something here refuses.
interface ScopeRefusal {
  code: string;
  reason: string;
  detail: string;
  settings?: string[];
}

// A rule over a write's parsed body and the realm the administrator signed in
// through: a sentence when the action is service-wide, '' otherwise.
type ActionRule = (body: any, realmId?: string) => string;

// A rule over a read's query, the same way.
type ReadRule = (query: any, realmId?: string) => string;

interface AdminScopeDeps {
  log: { debug(message: string): void };
  // The setting table and the per-process test, from `common/config.js`.
  settings: () => ReadonlyArray<{ key: string }>;
  isPerProcess: (key: string) => boolean;
}

// Pages whose whole subject is the process. A prefix ends at a segment
// boundary, so `/admin/tls` covers `/admin/tls/trust` and not `/admin/tlsx`.
/**
 * Console pages whose whole subject is the process, refused to a realm
 * administrator whatever the method. A prefix ends at a segment boundary.
 */
const SERVICE_PAGES = [
  '/admin/persistence',
  '/admin/cluster',
  '/admin/database',
  '/admin/encryption',
  '/admin/secrets',
  // Every realm's partition of every cache, and the process-wide ones (#74).
  '/admin/caches',
  // The request and hosted-surface pools of the node (#327). Worker
  // threads since #364; no post-quantum pool since #363.
  '/admin/worker-pools',
  // The container's CPU and memory and every process of the node (#329).
  '/admin/node-health',
  '/admin/debugger',
  '/admin/tls',
  // `/admin/kerberos` and `/admin/kerberos/principals` LEFT THIS LIST on
  // 2026-09-15, when a trust realm got a Kerberos realm and a principal
  // database of its own: what those pages show is then the realm's own, and a
  // realm administrator managing their realm's people and service principals
  // is exactly #32's rule. The settings that are still the PROCESS's — the two
  // sockets and the development-mode trust — are refused by
  // SERVICE_SETTING_KEYS below, per key rather than by the `krb5.` prefix this
  // used to carry.
  '/admin/ldap/service',
  // The explorer mints a DEFAULT-realm token for whoever holds the session,
  // which would hand a realm administrator a service credential. It is a
  // realm page only once it mints a realm token for a realm authority.
  '/admin/api-explorer'
  // `/admin/risk` and `/admin/risk-scoring` LEFT THIS LIST on 2026-09-22
  // (#62; rcbj: "realm admins see /admin/risk"). What they show is mostly
  // the realm's own — its assessments, its people's standings, its refused
  // passwords, its operator allow and deny lists — and the parts that are
  // the service's are refused below (`/admin/risk`'s action rule) and left
  // off the page by `admin-ui/risk_admin.ts` for a realm authority: the
  // service datasets' controls, the providers' terms and who accepted them,
  // the `risk.` settings, and this process's own counts.
];

// Settings a realm administrator may not write. A row a realm may not carry at
// all (`perProcess`, the two `realms.*` rows) is refused by
// `settingIsServiceOnly()` without being listed; these are the prefixes and
// keys a realm CAN carry that still name the whole service.
/**
 * Setting-key prefixes a realm can carry that still name the whole service, and
 * which a realm administrator may not write.
 */
const SERVICE_SETTING_PREFIXES = [
  'admin.', 'adminApi.', 'realms.', 'workers.', 'persistence.', 'debugger.',
  'tls.', 'keys.', 'security.passwordHash', 'risk.',
  // Which hosts a realm's attribute sources may name (#94): the service's
  // bound on its realm administrators, so not theirs to widen.
  'attributeSources.hostPatterns'
];

/**
 * Setting keys a realm can carry that still name the whole service, and which a
 * realm administrator may not write.
 */
const SERVICE_SETTING_KEYS = [
  'global.logLevel', 'global.mode', 'global.trustProxy', 'global.publicBaseUrl',
  // The direct name for mutual TLS (#1342): a door on the process's listener
  // that every realm's RFC 8705 aliases point at. `perProcess` on its row
  // already makes it the service's (#2478); it is named here as well so
  // that this list, read alone, is the whole of what a realm administrator
  // may not write beside the public base it pairs with.
  'global.mtlsBaseUrl',
  'pki.revocationCrlIssuersFile', 'pki.revocationLdapCaFile',
  'pki.revocationHttpsCaFile',
  // The four outbound CA files (#171) name a file on the SERVICE'S host, as
  // `pki.revocationLdapCaFile` does, and what they trust is the operator's.
  'gnap.pushCaFile', 'ssf.pushCaFile', 'federation.outboundCaFile',
  'xacml.pepNotifyCaFile',
  'pki.revocationLdapDirectory', 'pki.distributionPort',
  'pki.distributionBaseUrl', 'pki.distributionLdapHost',
  'pki.distributionLdapPort', 'pki.httpPort',
  'spiffe.workloadSocket', 'spiffe.serverSocket', 'spiffe.grpcHost',
  'spiffe.workloadPort', 'spiffe.serverPort',
  // KERBEROS, PER KEY SINCE 2026-09-15 (it was the `krb5.` prefix). A realm
  // carries its own Kerberos realm, principal database and keys, so the rows
  // those are built from are the realm administrator's. This one is not:
  // the KDC's SOCKET is bound once for the process (the protected service's,
  // `krb5.servicePort`, left with #595). The development-mode trust's four
  // were here until #430 retired them: a trust is a record in the realm's
  // own directory now, the realm administrator's like its people.
  'krb5.kdcPort'
];

/**
 * Draws the line a realm administrator may not cross: service pages, actions
 * that reach past the realm, and service-wide settings, for the console and the
 * management API alike.
 */
class AdminScope {
  /**
   * See the module's `SERVICE_PAGES`.
   */
  static readonly SERVICE_PAGES = SERVICE_PAGES;
  /**
   * See the module's `SERVICE_SETTING_PREFIXES`.
   */
  static readonly SERVICE_SETTING_PREFIXES = SERVICE_SETTING_PREFIXES;
  /**
   * See the module's `SERVICE_SETTING_KEYS`.
   */
  static readonly SERVICE_SETTING_KEYS = SERVICE_SETTING_KEYS;

  // The realm-scoped pages whose ACTIONS can reach past the realm, and what
  // each refuses. Each rule is handed the parsed body and the realm the
  // administrator signed in through and answers a sentence when the action is
  // service-wide.
  private readonly serviceActions: Record<string, ActionRule>;

  // The realm-scoped pages whose QUERY can name another realm, and what each
  // refuses to a realm administrator: `/admin/realms?realm=<id>` draws that
  // realm's row, its settings and its overrides.
  private readonly realmReads: Record<string, ReadRule>;

  /**
   * Builds an instance and its tables of service-wide actions and realm-naming
   * queries.
   *
   * @param deps - the logger, the setting table and the per-process test
   */
  constructor(private readonly deps: AdminScopeDeps) {
    deps.log.debug("Entering AdminScope.constructor().");
    const log = deps.log;
    const self = this;
    this.serviceActions = {
      '/admin/realms': function (body, realmId) {
        log.debug("Entering the realms action rule.");
        const action = String((body && body.action) || '').trim();
        if (action === 'create' || action === 'remove') {
          log.debug("Leaving the realms action rule. Service-wide.");
          return 'Creating or removing a trust realm is a service ' +
                 'administrator\'s act.';
        }
        const id = String((body && body.id) || '').trim();
        if (id && id !== realmId) {
          log.debug("Leaving the realms action rule. Another realm.");
          return 'That action names the "' + id + '" realm, and a realm ' +
                 'administrator of "' + realmId + '" may change that realm ' +
                 'only.';
        }
        log.debug("Leaving the realms action rule. Allowed.");
        return '';
      },
      '/admin/pki': function (body, realmId) {
        log.debug("Entering the PKI action rule.");
        const action = String((body && body.action) || '').trim();
        const scope = String((body && body.scope) || '').trim();
        if (action === 'build-root' ||
            (action === 'rekey-ca-into-hsm' &&
             String((body && body.tier) || '').trim() === 'root')) {
          log.debug("Leaving the PKI action rule. The Root.");
          return 'Replacing the service Root re-certifies every realm\'s ' +
                 'branch, so it is a service administrator\'s act.';
        }
        // Whatever scope it names: a serial on the Root's list is the
        // service's to revoke (rcbj on #3174), and to release (#3228): both
        // act on the one list, whatever scope is named.
        if ((action === 'revoke-certificate' || action === 'release-hold') &&
            String((body && body.ca) || '').trim() === 'root') {
          log.debug("Leaving the PKI action rule. The Root's list.");
          return (action === 'release-hold' ? 'Releasing' : 'Revoking') +
                 ' a certificate on the Root\'s list reaches past ' +
                 'one realm, so it is a service administrator\'s act.';
        }
        // Signing with the Root and replacing it (#3269). What is under it is
        // asked of the PKI LAZILY, as the scheduler is below.
        if (action === 'import-ca' &&
            String((body && body.useCase) || '').trim() === 'root') {
          log.debug("Leaving the PKI action rule. An imported Root.");
          return 'Importing the service Root replaces every realm\'s anchor, ' +
                 'so it is a service administrator\'s act.';
        }
        if (action === 'issue-certificate' &&
            require('../common/pki').issuerIsTheRoots(realmId,
              String((body && body.pki_issuer) || ''))) {
          log.debug("Leaving the PKI action rule. Signed by the Root.");
          return 'Signing with the service Root reaches past one realm, so ' +
                 'it is a service administrator\'s act.';
        }
        if (scope.charAt(0) === '*') {
          log.debug("Leaving the PKI action rule. A service branch.");
          return 'That action names the "' + scope + '" branch, which ' +
                 'belongs to the whole service rather than to a realm.';
        }
        log.debug("Leaving the PKI action rule. Allowed.");
        return '';
      },
      // THE SCHEDULER (#49): a realm administrator may run their own realm's
      // row of a realm-scoped job and nothing else — a service job and the
      // step-down belong to the whole service. The job's scope is asked of
      // the scheduler LAZILY: it is a library this module must not load
      // before the composition root has.
      '/admin/scheduler': function (body, realmId) {
        log.debug("Entering the scheduler action rule.");
        const action = String((body && body.action) || '').trim();
        if (action === 'step-down') {
          log.debug("Leaving the scheduler action rule. Step-down.");
          return 'Handing the scheduler to another node is a service ' +
                 'administrator\'s act.';
        }
        if (action === 'run') {
          const id = String((body && body.job) || '').trim();
          const job = require('../cluster/scheduler').job(id);
          if (job && job.scope !== 'realm') {
            log.debug("Leaving the scheduler action rule. A service job.");
            return id + ' runs for the whole service, not for one realm.';
          }
          const named = String((body && body.realm) || '').trim();
          if (named && named !== realmId) {
            log.debug("Leaving the scheduler action rule. Another realm.");
            return 'That run names the "' + named + '" realm, and a realm ' +
                   'administrator of "' + realmId + '" may run jobs in that ' +
                   'realm only.';
          }
        }
        log.debug("Leaving the scheduler action rule. Allowed.");
        return '';
      },
      // RISK SCORING (#62): a realm administrator manages their own
      // realm's operator lists and nothing else — every other dataset, and
      // a provider's terms, are the whole service's. The catalogue is asked
      // LAZILY, for the scheduler rule's reason.
      '/admin/risk': function (body, realmId) {
        log.debug("Entering the risk action rule.");
        const action = String((body && body.action) || '').trim();
        if (action === 'accept-terms') {
          log.debug("Leaving the risk action rule. Terms.");
          return 'A provider\'s terms are accepted for the whole service, ' +
                 'so that is a service administrator\'s act.';
        }
        const dataset = String((body && body.dataset) || '').trim();
        const entry = dataset
          ? require('../risk/risk_datasets').CATALOGUE[dataset] : null;
        if (entry && !entry.perRealm) {
          log.debug("Leaving the risk action rule. A service dataset.");
          return dataset + ' is the whole service\'s dataset; a realm ' +
                 'administrator manages their realm\'s operator allow and ' +
                 'deny lists only.';
        }
        const named = String((body && body.realm) || '').trim();
        if (entry && named !== realmId) {
          log.debug("Leaving the risk action rule. Another realm.");
          return 'That action names the "' + (named || 'default') +
                 '" realm\'s list, and a realm administrator of "' +
                 realmId + '" may change that realm\'s lists only.';
        }
        log.debug("Leaving the risk action rule. Allowed.");
        return '';
      },
      // KERBEROS TRUSTS (#430 Phase 4): a realm administrator manages their
      // realm's trust records — add, change, enable, disable, rotate,
      // remove — and nothing that writes ANOTHER realm's directory: `pair`
      // writes the partner trust realm's record, and so does a rotation
      // with `mirror`. Those are a service administrator's acts.
      '/admin/kerberos/trusts': function (body, realmId) {
        log.debug("Entering the Kerberos trusts action rule.");
        const action = String((body && body.action) || '').trim();
        const mirrored = !!body && (body.mirror === true ||
                                    String(body.mirror) === 'true');
        if (action === 'pair' || (action === 'rotate-key' && mirrored)) {
          log.debug("Leaving the Kerberos trusts action rule. Another " +
                    "realm.");
          return (action === 'pair' ? 'Pairing a trust' : 'Rotating both ' +
                  'sides of a trust') + ' writes the partner trust realm\'s ' +
                 'record as well, and a realm administrator of "' + realmId +
                 '" may change that realm only.';
        }
        log.debug("Leaving the Kerberos trusts action rule. Allowed.");
        return '';
      },
      '/admin/keys/export': function (body) {
        return self.tlsServerKeyRule(body);
      },
      // The management API's spelling of the same export: `POST
      // /admin-api/keys/export` is an `export` action on `/admin/keys`.
      '/admin/keys': function (body) {
        log.debug("Entering the key action rule.");
        log.debug("Leaving the key action rule.");
        return String((body && body.action) || '') === 'export'
          ? self.tlsServerKeyRule(body) : '';
      }
    };
    const realmNamed = function (query: any, realmId?: string): string {
      log.debug("Entering the realm-named read rule.");
      const raw = query ? query.realm : '';
      const id = String((Array.isArray(raw) ? raw[0] : raw) || '').trim();
      log.debug("Leaving the realm-named read rule.");
      return id && id !== realmId
        ? 'That page names the "' + id + '" realm, and a realm ' +
          'administrator of "' + realmId + '" may read that realm only.'
        : '';
    };
    this.realmReads = {
      // The risk pages take `?realm=` (#62), as the realms page does.
      '/admin/risk': realmNamed,
      '/admin/risk-scoring': realmNamed,
      '/admin/realms': function (query, realmId) {
        log.debug("Entering the realms read rule.");
        const raw = query ? query.realm : '';
        const id = String((Array.isArray(raw) ? raw[0] : raw) || '').trim();
        log.debug("Leaving the realms read rule.");
        return id && id !== realmId
          ? 'That page names the "' + id + '" realm, and a realm ' +
            'administrator of "' + realmId + '" may read that realm only.'
          : '';
      }
    };
    deps.log.debug("Leaving AdminScope.constructor().");
  }

  // What the composition root passes: the real modules, as the load-time
  // instance was built from before R2 (#50). The setting table is read when
  // it is asked, as `config.SETTINGS` was.
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): AdminScopeDeps {
    helpers.log.debug("Entering AdminScope.defaultDeps().");
    helpers.log.debug("Leaving AdminScope.defaultDeps().");
    return {
      log: helpers.log,
      settings: function () {
        return config.SETTINGS;
      },
      isPerProcess: config.isPerProcess
    };
  }

  // The one key on `/admin/keys` that is not a realm's.
  private tlsServerKeyRule(body: any): string {
    const { log } = this.deps;
    log.debug("Entering AdminScope.tlsServerKeyRule().");
    const key = String((body && body.key) || '').trim();
    log.debug("Leaving AdminScope.tlsServerKeyRule().");
    return key === 'tls-server'
      ? 'The TLS listener\'s private key belongs to the process, which every ' +
        'realm shares.'
      : '';
  }

  // Whether `path` is `prefix` or under it, at a segment boundary.
  private under(path: string, prefix: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AdminScope.under().");
    const p = String(path || '');
    log.debug("Leaving AdminScope.under().");
    return p === prefix || p.indexOf(prefix + '/') === 0;
  }

  /**
   * Answers whether a console path is a service page, or under one.
   *
   * @param path - the console path, realm prefix stripped
   * @returns true for a page whose subject is the whole process
   */
  pageIsService(path: string): boolean {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminScope.pageIsService(). " + path);
    const hit = SERVICE_PAGES.some(function (prefix) {
      return self.under(path, prefix);
    });
    log.debug("Leaving AdminScope.pageIsService(). " + hit);
    return hit;
  }

  private knownSetting(key: string): boolean {
    const { log, settings } = this.deps;
    log.debug("Entering AdminScope.knownSetting().");
    const hit = settings().some(function (setting) {
      return setting.key === key;
    });
    log.debug("Leaving AdminScope.knownSetting().");
    return hit;
  }

  /**
   * Answers whether a realm administrator may not write a setting: a
   * per-process row, or one of the listed service keys or prefixes.
   *
   * @param key - the setting's key
   * @returns true when only a service administrator may write it
   */
  settingIsServiceOnly(key: string): boolean {
    const { log, isPerProcess } = this.deps;
    log.debug("Entering AdminScope.settingIsServiceOnly(). " + key);
    const name = String(key || '');
    const hit = isPerProcess(name) ||
      SERVICE_SETTING_KEYS.indexOf(name) >= 0 ||
      SERVICE_SETTING_PREFIXES.some(function (prefix) {
        return name.indexOf(prefix) === 0;
      });
    log.debug("Leaving AdminScope.settingIsServiceOnly(). " + hit);
    return hit;
  }

  // Every setting a body names that a realm administrator may not write, by
  // any name `SecurityOperations.settingsNamedIn()` reads (#3175).
  /**
   * Lists every setting a request body names that a realm administrator may not
   * write, set or reset.
   *
   * @param body - the parsed body of a console or API write
   * @returns the service-only keys it names
   */
  serviceSettingsIn(body: any): string[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminScope.serviceSettingsIn().");
    const named = [];
    const add = function (key) {
      log.debug("Entering add().");
      if (self.knownSetting(key) && self.settingIsServiceOnly(key) &&
          named.indexOf(key) < 0) {
        named.push(key);
      }
      log.debug("Leaving add().");
    };
    SecurityOperations.settingsNamedIn(body).forEach(add);
    log.debug("Leaving AdminScope.serviceSettingsIn(). " + named.length + ".");
    return named;
  }

  // The action rule for a page, or null.
  /**
   * Answers the rule that refuses a page's service-wide actions.
   *
   * @param path - the console path
   * @returns the page's action rule, or null when it has none
   */
  actionRuleFor(path: string): ActionRule | null {
    const { log } = this.deps;
    log.debug("Entering AdminScope.actionRuleFor().");
    log.debug("Leaving AdminScope.actionRuleFor().");
    return this.serviceActions[path] || null;
  }

  // -------------------------------------------------------------------------
  // THE DECISION. `state` is `gateStateFor()`'s answer; `path` is the console
  // path the request is for, realm prefix already stripped; `body` is the
  // parsed body of a write, or null for a read; `query` is the query string.
  // Answers null when nothing here refuses, or `{ code, reason, detail }`.
  //
  // A SERVICE authority is never refused here — a service administrator
  // reaches everything, in every realm, exactly as before #32. Nor is an
  // unauthenticated request: the gate has already sent that one to sign in.
  // -------------------------------------------------------------------------
  /**
   * Decides whether a request is refused to a realm administrator.
   *
   * A service authority and an unauthenticated request are never refused here.
   * @param state - `gateStateFor()`'s answer for the request
   * @param path - the console path, realm prefix stripped
   * @param body - the parsed body of a write, or null for a read
   * @param query - the query string
   * @returns null when nothing refuses, or `{ code, reason, detail }`
   */
  refusalFor(state: ScopeState | null | undefined, path: string, body?: any,
             query?: any): ScopeRefusal | null {
    const { log } = this.deps;
    log.debug("Entering AdminScope.refusalFor(). " + path);
    if (!state || state.authority !== 'realm') {
      log.debug("Leaving AdminScope.refusalFor(). Not a realm authority.");
      return null;
    }
    if (this.pageIsService(path)) {
      log.debug("Leaving AdminScope.refusalFor(). A service page.");
      return { code: 'STS-ADMIN-0787', reason: 'service_page',
               detail: path + ' is about the whole service, which a realm ' +
                       'administrator of "' + state.identityRealm + '" does ' +
                       'not administer.' };
    }
    const reads = this.realmReads[path];
    const named = reads ? reads(query, state.identityRealm) : '';
    if (named) {
      log.debug("Leaving AdminScope.refusalFor(). Another realm named.");
      return { code: 'STS-ADMIN-0787', reason: 'service_action',
               detail: named };
    }
    if (body) {
      const rule = this.serviceActions[path];
      const why = rule ? rule(body, state.identityRealm) : '';
      if (why) {
        log.debug("Leaving AdminScope.refusalFor(). A service action.");
        return { code: 'STS-ADMIN-0787', reason: 'service_action',
                 detail: why };
      }
      const settings = this.serviceSettingsIn(body);
      if (settings.length) {
        log.debug("Leaving AdminScope.refusalFor(). Service settings.");
        return { code: 'STS-ADMIN-0788', reason: 'service_setting',
                 settings: settings,
                 detail: 'A realm administrator may not change ' +
                         settings.join(', ') + ': ' +
                         (settings.length === 1 ? 'it names' : 'they name') +
                         ' the whole service rather than the "' +
                         state.identityRealm + '" realm.' };
      }
    }
    log.debug("Leaving AdminScope.refusalFor(). Allowed.");
    return null;
  }

  // Whether a navigation row is drawn for this state. Only service pages are
  // hidden, and only from a realm authority.
  /**
   * Answers whether a navigation row is drawn: only service pages are hidden,
   * and only from a realm authority.
   *
   * @param state - `gateStateFor()`'s answer for the request
   * @param path - the page's console path
   * @returns true when the row is drawn
   */
  pageVisible(state: ScopeState | null | undefined, path: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AdminScope.pageVisible().");
    const visible = !(state && state.authority === 'realm' &&
                      this.pageIsService(path));
    log.debug("Leaving AdminScope.pageVisible(). " + visible);
    return visible;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<AdminScope>(
  'admin-ui/admin_scope',
  () => new AdminScope(AdminScope.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * What a realm administrator may not reach: the one place the line between a
 * realm's administration and the whole service's is drawn, for the console and
 * `/admin-api` alike.
 * @namespace
 */
export = {
  AdminScope: AdminScope,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: AdminScope): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  SERVICE_PAGES: AdminScope.SERVICE_PAGES,
  SERVICE_SETTING_PREFIXES: AdminScope.SERVICE_SETTING_PREFIXES,
  SERVICE_SETTING_KEYS: AdminScope.SERVICE_SETTING_KEYS,
  pageIsService: slot.forward('pageIsService'),
  settingIsServiceOnly: slot.forward('settingIsServiceOnly'),
  serviceSettingsIn: slot.forward('serviceSettingsIn'),
  actionRuleFor: slot.forward('actionRuleFor'),
  refusalFor: slot.forward('refusalFor'),
  pageVisible: slot.forward('pageVisible')
};
