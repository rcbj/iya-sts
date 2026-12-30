// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_api_recent_sign_in.js
//
// ===========================================================================
// THE MANAGEMENT API'S OTHER SENSITIVE ACTS NEED A RECENT SIGN-IN (#2161,
// ASVS 5.0.0 7.5.3; rcbj, 2026-11-24).
//
// Until #2161 only the credential acts of `/users/:action` and
// `/mfa/:action` asked for one (#1538). Now the role grants and removals, the
// trust realms, the PKI, the keys and the key-encryption key, the secret
// push destinations and the settings ask for one as well, through one check
// in `registerRoutes()` driven by `RECENT_SIGN_IN_TAGS`, `_ROUTES` and
// `_ACTIONS` in `mgmt-api/admin_api.ts`. In a CHILD PROCESS with the whole
// stack on an ephemeral port (`admin_users_delete.js`'s arrangement), a
// person holding Admin Write and the console's DPoP-bound token minted for
// them, with `account.recentAuthMinutes` at 15:
//
//   A. THE TABLE: every POST row of a family's tag — #2161's Admin roles,
//      Roles, Trust realms, PKI and Configuration, and since #2247 XACML,
//      Applications, Federation and the rest of `RECENT_SIGN_IN_TAGS` — and
//      every action of a family's route is in a family unless it writes
//      nothing, and each tag and route names an operation that exists;
//      the acts declared by action (the krbtgt rotations and a keytab
//      reset, and #2247's on `/users`, `/tokens`, `/logout` and `/mail`)
//      are, and their neighbours are not; the application form's
//      generate-secret helper is not; an operation of no family (a
//      session's end) is in none.
//   B. ONE OPERATION OF EACH FAMILY, signed in an hour ago, is answered 401
//      `insufficient_user_authentication` with `max_age=900` (RFC 9470),
//      and nothing changed: a role grant, a realm's creation, a certificate
//      revocation, a key-encryption-key family act, a setting, and
//      `global.mode`; and (#2247) an application's and a federation
//      relationship's creation, an access policy's change, a group's
//      creation and a revoked token's restoration.
//   C. THE SAME OPERATIONS, signed in a minute ago, reach their handler:
//      the grant, the realm, the setting, the application, the
//      relationship and the group are made, and the acts on something
//      nobody made (a serial, a policy, a token) are the handler's own
//      refusals, not the 401.
//   D. A PROGRAM is never asked: with a client-credentials caller the check
//      answers "not stale", whatever the setting.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'admin_api_recent_sign_in',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.ARS_ROOT;
  const OUT = process.env.ARS_OUT;
  const http = require('http');
  let dpopKit = null;
  const DPOP = {
    get jkt() {
      dpopKit = dpopKit || require(ROOT_DIR + '/tests/tools/console_dpop')
        .consoleDpop(ROOT_DIR);
      return dpopKit.jkt;
    },
    headers: function (method, url, token) {
      dpopKit = dpopKit || require(ROOT_DIR + '/tests/tools/console_dpop')
        .consoleDpop(ROOT_DIR);
      return dpopKit.headers(method, url, token);
    }
  };
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  // One API call, with the console token's proof.
  function call(port, method, urlPath, token, body) {
    return new Promise(function (resolve, reject) {
      const text = body === undefined ? null : JSON.stringify(body);
      const headers = { accept: 'application/json' };
      if (token) {
        Object.assign(headers, DPOP.headers(method, 'http://127.0.0.1:' +
                                            port + urlPath.split('?')[0],
                                            token));
      }
      if (text) {
        headers['content-type'] = 'application/json';
        headers['content-length'] = Buffer.byteLength(text);
      }
      const req = http.request({ host: '127.0.0.1', port: port,
                                 path: urlPath, method: method,
                                 headers: headers }, function (res) {
        let raw = '';
        res.on('data', function (d) { raw += d; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers,
                    text: raw, json: json });
        });
      });
      req.on('error', reject);
      if (text) {
        req.write(text);
      }
      req.end();
    });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const realms = require(ROOT_DIR + '/common/realms');
    const rbac = require(ROOT_DIR + '/admin-ui/admin_rbac');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const adminApi = require(ROOT_DIR + '/mgmt-api/admin_api');
    const AdminApi = adminApi.AdminApi;

    config.setOverride('oauth2.consentRequired', false);

    // --- A. the table ----------------------------------------------------
    // #2161's five tags and four routes, and #2247's (ASVS 5.0.0 7.5.3,
    // the Level 3 re-sweep): the policies, the federation relationships,
    // the applications and every other family that decides who can sign
    // in, what they are issued or where it goes.
    const FAMILY_TAGS = ['Admin roles', 'Roles', 'Trust realms', 'PKI',
      'Configuration', 'XACML', 'Applications', 'Federation', 'SAML 2.0',
      'SAML 1.1', 'Authorization servers', 'OpenID Federation', 'SPIFFE',
      'Policies', 'Delegation', 'Ownership', 'Groups', 'Devices',
      'Token lifetimes', 'SAML assertions', 'Custom claims',
      'UserInfo claims', 'Custom SAML attributes', 'Credential claims',
      'SCIM', 'Risk', 'UMA', 'ACME', 'EST', 'SCEP'];
    const FAMILY_ROUTES = ['/admin-api/keys/:action',
      '/admin-api/encryption/:action', '/admin-api/tls/trust/:action',
      '/admin-api/secret-destinations/:action',
      '/admin-api/attribute-sources/:action',
      '/admin-api/hardware-tokens/:action', '/admin-api/openpgp/:action',
      '/admin-api/kerberos/trusts/:action',
      '/admin-api/kerberos/claims/:action',
      '/admin-api/claim-providers/:action', '/admin-api/ssf/:action',
      '/admin-api/listeners/:action', '/admin-api/audit-export/:action',
      '/admin-api/registration/:action'];
    // Every tag and route above must name something that is there, or a
    // rename would leave its family empty and this table green.
    const tagsSeen = {};
    const routesSeen = {};
    adminApi.ROUTES.forEach(function (entry) {
      if (entry.method === 'POST') {
        tagsSeen[String(entry.tag)] = true;
        routesSeen[String(entry.route || entry.path || '')] = true;
      }
    });
    const absent = FAMILY_TAGS.filter(function (tag) {
      return !tagsSeen[tag];
    }).concat(FAMILY_ROUTES.filter(function (route) {
      return !routesSeen[route];
    }));
    note(absent.length === 0, 'A0. every family tag and route names a POST ' +
         'operation that exists', 'absent: ' + absent.join(', '));
    const missed = [];
    const wrong = [];
    let covered = 0;
    adminApi.ROUTES.forEach(function (entry) {
      if (entry.method !== 'POST') {
        return;
      }
      const route = String(entry.route || entry.path || '');
      const inFamily = FAMILY_TAGS.indexOf(String(entry.tag)) >= 0 ||
                       FAMILY_ROUTES.indexOf(route) >= 0;
      const actions = (entry.actions && entry.actions.length)
        ? entry.actions : [{ action: '' }];
      actions.forEach(function (one) {
        const family = AdminApi.recentSignInFamilyOf(entry, one.action);
        if (inFamily && !one.writesNothing) {
          covered += 1;
          if (!family) {
            missed.push(route + ' ' + one.action);
          }
        } else if (family && one.writesNothing) {
          wrong.push(route + ' ' + one.action);
        }
      });
    });
    note(missed.length === 0 && wrong.length === 0 && covered > 40,
         'A1. every act of the families\' tags and routes is in a family, ' +
         'and none that writes nothing (' + covered + ' acts)',
         'missed: ' + missed.join(', ') + ' wrong: ' + wrong.join(', '));
    // The families declared by ACTION (#2247): each named act is asked, and
    // a neighbour on the same route that only takes away or edits a
    // profile is not.
    const byAction = [
      ['/admin-api/users/:action', 'issue-activation', true],
      ['/admin-api/users/:action', 'stop-requiring-mfa', true],
      ['/admin-api/users/:action', 'add-certificate', true],
      ['/admin-api/users/:action', 'set-service-account-destination', true],
      ['/admin-api/users/:action', 'set-may-act', true],
      ['/admin-api/users/:action', 'answer-ciba-request', true],
      ['/admin-api/users/:action', 'issue-tls-client-certificate', true],
      ['/admin-api/users/:action', 'issue-signing-certificate', true],
      ['/admin-api/users/:action', 'federation-link', true],
      ['/admin-api/users/:action', 'enrol-self-issued-subject', true],
      ['/admin-api/users/:action', 'set-pseudonyms', true],
      ['/admin-api/users/:action', 'import-u2f-key', true],
      ['/admin-api/users/:action', 'finish-passkey-enrolment', true],
      ['/admin-api/users/:action', 'revoke-tls-client-certificate', false],
      ['/admin-api/agents/:action', 'create', true],
      ['/admin-api/agents/:action', 'issueCredential', true],
      ['/admin-api/agents/:action', 'resume', true],
      ['/admin-api/agents/:action', 'suspend', false],
      ['/admin-api/agents/:action', 'quarantine', false],
      ['/admin-api/agent-delegations/:action', 'grant', true],
      ['/admin-api/agent-delegations/:action', 'revoke', false],
      ['/admin-api/agent-platforms/:action', 'register', true],
      ['/admin-api/agent-risk/:action', 'clearCompromise', true],
      ['/admin-api/agent-risk/:action', 'compromise', false],
      ['/admin-api/users/:action', 'update-fields', false],
      ['/admin-api/users/:action', 'enable', true],
      ['/admin-api/users/:action', 'begin-passkey-enrolment', true],
      ['/admin-api/users/:action', 'begin-passkey-upgrade', true],
      ['/admin-api/users/:action', 'disable', false],
      ['/admin-api/vc-status/:action', 'reinstate', true],
      ['/admin-api/vc-status/:action', 'suspend', false],
      ['/admin-api/users/:action', 'require-mfa', false],
      ['/admin-api/tokens/:action', 'restore', true],
      ['/admin-api/tokens/:action', 'restore-set', true],
      ['/admin-api/tokens/:action', 'revoke', false],
      ['/admin-api/logout/:action', 'restore-token', true],
      ['/admin-api/logout/:action', 'global', false],
      ['/admin-api/mail/:action', 'save-template', true],
      ['/admin-api/mail/:action', 'test', false],
      ['/admin-api/scheduler/:action', 'run', true],
      ['/admin-api/scheduler/:action', 'step-down', false]
    ];
    const actionWrong = byAction.filter(function (row) {
      const entry = adminApi.ROUTES.filter(function (one) {
        return one.method === 'POST' && one.route === row[0];
      })[0];
      const declared = !!entry && (entry.actions || []).some(function (one) {
        return one.action === row[1];
      });
      return !declared ||
        !!AdminApi.recentSignInFamilyOf(entry, row[1]) !== row[2];
    }).map(function (row) {
      return row[0] + ' ' + row[1] + '=' + row[2];
    });
    note(actionWrong.length === 0, 'A1b. the acts named by action are asked ' +
         'and their neighbours are not', actionWrong.join(', '));
    // The person editor's acts, by the attribute the body names.
    const people = adminApi.ROUTES.filter(function (one) {
      return one.method === 'POST' &&
        one.route === '/admin-api/users/:action';
    })[0];
    const bodies = [
      [{ attribute: 'stsCertificateBinding', value: 'x' }, true],
      [{ attribute: 'STSPIVCARDUUID;x', value: 'x' }, true],
      [{ fields: { mail: 'a@b.test', stsPivCardUuid: 'x' } }, true],
      [{ fields: [{ name: 'mail' }, { name: 'stscertificatebinding' }] },
       true],
      [{ attribute: 'telephoneNumber', value: 'x' }, false],
      [{ fields: { mail: 'a@b.test' } }, false], [undefined, false]
    ].filter(function (row) {
      return ['set-attribute', 'add-attribute', 'update-fields'].some(
        function (action) {
          return !!AdminApi.recentSignInFamilyOf(people, action, null,
                                                 row[0]) !== row[1];
        });
    });
    note(bodies.length === 0, 'A1d. an edit of an attribute that binds a ' +
         'certificate or a card is asked, and another is not',
         JSON.stringify(bodies));
    // A form helper writes nothing and is not asked, even in a family that
    // is taken whole: the new application form's generate-secret.
    const helperRoute = adminApi.ROUTES.filter(function (one) {
      return one.route === '/admin-api/console/applications/:action';
    })[0];
    note(!!helperRoute && AdminApi.recentSignInFamilyOf(helperRoute,
                                                        'generate-secret') ===
         null && AdminApi.recentSignInFamilyOf(
           adminApi.ROUTES.filter(function (one) {
             return one.method === 'POST' &&
               one.route === '/admin-api/applications/:action';
           })[0], 'rotate-secret') === 'Applications',
         'A1c. generate-secret (a form helper) is not asked; an ' +
         'application\'s rotate-secret is');
    const principals = adminApi.ROUTES.filter(function (entry) {
      return entry.route === '/admin-api/kerberos/principals/:action';
    })[0];
    const kerberos = (principals && principals.actions || [])
      .map(function (one) {
        return one.action + '=' +
          !!AdminApi.recentSignInFamilyOf(principals, one.action);
      });
    note(kerberos.indexOf('rotate-krbtgt=true') >= 0 &&
         kerberos.indexOf('rotate-krbtgt-invalidate=true') >= 0 &&
         kerberos.indexOf('reset-person-keytab=true') >= 0 &&
         kerberos.indexOf('create-service=false') >= 0,
         'A2. the krbtgt rotations and a keytab reset are asked, and the ' +
         'Kerberos principals\' other acts are not', kerberos.join(' '));
    const sessions = adminApi.ROUTES.filter(function (entry) {
      return entry.route === '/admin-api/sessions/:action';
    })[0];
    note(!!sessions && sessions.actions.every(function (one) {
      return !AdminApi.recentSignInFamilyOf(sessions, one.action);
    }) && AdminApi.recentSignInFamilyOf(sessions, 'x',
                                         { kind: 'policy' }) !== null,
         'A3. an act of no family is in none, unless the gate called it a ' +
         'security change (#645)');

    // --- the stack ---------------------------------------------------------
    const stamp = String(process.pid);
    const WRITER = 'ars-writer-' + stamp;
    const GRANTEE = 'ars-grantee-' + stamp;
    const inDefault = function (fn) {
      return realms.run(realms.DEFAULT_REALM, fn);
    };
    const subjectOf = function (name) {
      const found = ldap.locateEntry(name);
      const stored = found && found.stored;
      return stored ? 'urn:uuid:' +
        String([].concat(stored.attributes.entryuuid)[0]).toLowerCase() : '';
    };
    [WRITER, GRANTEE].forEach(function (name) {
      ldap.createUser(name, { invent: false });
    });
    inDefault(function () {
      rbac.seedBootstrapAdministrator();
      rbac.grant(WRITER, 'write', { via: 'test' });
    });
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const mint = function (secondsAgo) {
      return inDefault(function () {
        return oauth2.accessTokenAsync(base, {
          jkt: DPOP.jkt, audience: base + '/admin-api',
          scope: 'admin:read admin:write', client_id: 'sts-admin-console',
          username: WRITER, sub: subjectOf(WRITER),
          auth_time: Math.floor(Date.now() / 1000) - secondsAgo });
      });
    };
    config.setOverride('account.recentAuthMinutes', 15);
    const stale = await mint(3600);
    const fresh = await mint(60);
    note(!!stale && !!fresh, 'precondition: both tokens were minted');

    const REALM = 'ars' + stamp;
    const SETTING = 'saml.organizationName';
    const before = String(config.value(SETTING) || '');
    const modeBefore = String(config.value('global.mode') || '');
    const holdsRead = function () {
      return inDefault(function () {
        const roster = rbac.rosterFor('read') || { members: [] };
        return JSON.stringify(roster.members).indexOf('uid=' + GRANTEE +
                                                      ',') >= 0;
      });
    };
    const readBefore = holdsRead();
    const APP = 'urn:ars:' + stamp;
    const FED = 'ars-fed-' + stamp;
    const GROUP = 'ars-group-' + stamp;
    // Whether a read names what a create made: asked with the fresh
    // token, which reads need no recent sign-in for.
    // Read off the answer's `matched`, never its text: a read ECHOES the
    // `q` it was asked, so the name is in the text whether or not the thing
    // exists.
    const present = async function (urlPath, what) {
      const r = await call(port, 'GET', urlPath, fresh);
      if (r.status !== HttpStatus.OK || !r.json) {
        return false;
      }
      if (/^\/admin-api\/(applications|groups|federation)\?/
          .test(urlPath)) {
        return Number(r.json.matched) > 0;
      }
      return r.text.indexOf(what) >= 0;
    };
    const FAMILIES = [
      { name: 'a role grant', path: '/admin-api/rbac/grant',
        body: { username: GRANTEE, role: 'read' },
        changed: function () {
          return holdsRead() !== readBefore;
        } },
      { name: 'a realm\'s creation', path: '/admin-api/realms/create',
        body: { id: REALM, name: 'Recent sign-in ' + stamp },
        changed: function () {
          return !!realms.get(REALM);
        } },
      { name: 'a certificate revocation', path: '/admin-api/pki/revoke-certificate',
        body: { ca: 'intermediate', serialHex: '0a1b2c3d4e',
                reason: 'keyCompromise' },
        changed: function () {
          return false;
        }, reachedIsEnough: true },
      { name: 'a key-encryption-key family act',
        path: '/admin-api/encryption/count-data-keys', body: {},
        changed: function () {
          return false;
        }, reachedIsEnough: true },
      { name: 'a setting', path: '/admin-api/config/set',
        body: { key: SETTING, value: 'Recent ' + stamp },
        changed: function () {
          return String(config.value(SETTING) || '') !== before;
        } },
      // #2247's three named families, and two of the others.
      { name: 'an application\'s creation',
        path: '/admin-api/applications/create',
        body: { identifier: APP, name: 'Recent sign-in ' + stamp },
        changed: function () {
          return present('/admin-api/applications?q=' +
                         encodeURIComponent(APP), APP);
        } },
      { name: 'a federation relationship\'s creation',
        path: '/admin-api/federation/create',
        body: { id: FED, role: 'service-provider', protocol: 'saml2',
                name: 'Recent sign-in ' + stamp,
                peer: 'https://idp.' + FED + '.example/saml' },
        changed: function () {
          return present('/admin-api/federation?q=' + FED, FED);
        } },
      { name: 'an access policy\'s change', path: '/admin-api/xacml/disable',
        body: { name: 'ars-none-' + stamp },
        changed: function () {
          return false;
        }, reachedIsEnough: true },
      { name: 'a group\'s creation', path: '/admin-api/groups/create',
        body: { group: GROUP },
        changed: function () {
          return present('/admin-api/groups?q=' + encodeURIComponent(GROUP),
                         GROUP);
        } },
      { name: 'a revoked token restored', path: '/admin-api/tokens/restore',
        body: { target: 'ars-none-' + stamp },
        changed: function () {
          return false;
        }, reachedIsEnough: true },
      { name: 'the mode', path: '/admin-api/config/set',
        body: { key: 'global.mode', value: modeBefore === 'product'
          ? 'development' : 'product' },
        changed: function () {
          return String(config.value('global.mode') || '') !== modeBefore;
        }, staleOnly: true }
    ];

    // --- B. stale --------------------------------------------------------
    for (const one of FAMILIES) {
      const r = await call(port, 'POST', one.path, stale, one.body);
      const challenge = String(r.headers['www-authenticate'] || '');
      note(r.status === HttpStatus.UNAUTHORIZED &&
           /error="insufficient_user_authentication"/.test(challenge) &&
           /max_age=900/.test(challenge) && !(await one.changed()),
           'B. ' + one.name + ' on a sign-in an hour old is asked to sign ' +
           'in again (401, RFC 9470), and nothing changed',
           r.status + ' ' + challenge + ' ' + r.text.slice(0, 200));
    }

    // --- C. fresh --------------------------------------------------------
    for (const one of FAMILIES) {
      if (one.staleOnly) {
        continue;
      }
      const r = await call(port, 'POST', one.path, fresh, one.body);
      const reached = r.status !== HttpStatus.UNAUTHORIZED &&
        !/insufficient_user_authentication/.test(r.text);
      // A serial nobody issued, and data keys this store does not keep,
      // are the handler's own refusals: what matters is that it ran.
      const expected = one.reachedIsEnough
        ? reached && r.status < HttpStatus.INTERNAL_SERVER_ERROR
        : reached && r.status === HttpStatus.OK && (await one.changed());
      note(expected, 'C. ' + one.name + ' on a sign-in a minute old reaches ' +
           'its handler', r.status + ' ' + r.text.slice(0, 300));
    }
    if (realms.get(REALM)) {
      realms.remove(REALM);
    }

    // --- D. a program --------------------------------------------------------
    note(AdminApi.signInIsStale({ kind: 'application' }) === false &&
         AdminApi.signInIsStale({ kind: 'person',
           authTime: Math.floor(Date.now() / 1000) - 3600 }) === true,
         'D. a program is never asked; a person an hour ago is');
    // A SERVICE ACCOUNT IS A PROGRAM TOO (#2762): its caller's kind is
    // `person`, and its client-credentials token has no auth_time.
    const accounts = require(ROOT_DIR + '/common/service_accounts');
    const realIsService = accounts.isServiceAccountName;
    accounts.isServiceAccountName = function (name) {
      return name === 'arsi-pep-service';
    };
    let serviceAsked = true;
    try {
      serviceAsked = AdminApi.signInIsStale({ kind: 'person',
                                              name: 'arsi-pep-service' });
    } finally {
      accounts.isServiceAccountName = realIsService;
    }
    note(serviceAsked === false,
         'D1. a service account (a person entry, no auth_time) is a ' +
         'program, and is never asked');
    // ASKED IN THE REALM THAT ISSUED THE TOKEN (#2767): the same name is a
    // service account in one realm and an administrator in another, and the
    // request's own realm says nothing about which the caller is.
    const SA_REALM = 'arssa' + stamp;
    realms.create({ id: SA_REALM, name: SA_REALM });
    accounts.isServiceAccountName = function (name) {
      return name === 'arsi-both' && realms.currentId() === SA_REALM;
    };
    const hourAgo = Math.floor(Date.now() / 1000) - 3600;
    const askedIn = function (administered, caller) {
      return realms.run(realms.get(administered), function () {
        return AdminApi.signInIsStale(Object.assign({ kind: 'person',
          name: 'arsi-both' }, caller));
      });
    };
    let crossRealm = {};
    try {
      crossRealm = {
        person: askedIn(SA_REALM, { realm: realms.DEFAULT_ID,
                                    authTime: hourAgo }),
        service: askedIn(realms.DEFAULT_ID, { realm: SA_REALM }),
        goneRealm: askedIn(SA_REALM, { realm: 'ars-no-such-realm' }),
        recoverKey: realms.run(realms.get(SA_REALM), function () {
          return require(ROOT_DIR + '/mgmt-api/hardware_tokens_api')
            .HardwareTokensApi.signInIsStale({ kind: 'person',
              name: 'arsi-both', realm: SA_REALM });
        })
      };
    } finally {
      accounts.isServiceAccountName = realIsService;
      realms.remove(SA_REALM);
    }
    note(crossRealm.person === true,
         'D1a. an administrator is asked under another realm whose service ' +
         'account has their name', JSON.stringify(crossRealm));
    note(crossRealm.service === false,
         'D1b. and that service account is not asked wherever it calls',
         JSON.stringify(crossRealm));
    note(crossRealm.goneRealm === true,
         'D1c. a caller whose realm is gone is a person, and is asked',
         JSON.stringify(crossRealm));
    note(crossRealm.recoverKey === false,
         'D1d. recover-key answers by the same rule: a service account is ' +
         'not asked', JSON.stringify(crossRealm));
    config.clearOverride('account.recentAuthMinutes');
    note(AdminApi.signInIsStale({ kind: 'person', authTime: 1 }) === false,
         'D2. and with the window at 0 (development) nobody is');

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'ars-' + process.pid + '-' +
                        Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      // THE OLD DEFAULT, SET EXPLICITLY (#2491): transactions.enforce is on
      // in product, which this child runs; it drives marked operations bare.
      env: Object.assign(clean, { STS_TRANSACTIONS_ENFORCE: 'warn',
                                  LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  ARS_ROOT: ROOT, ARS_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'admin_api_recent_sign_in',
  describe: 'role grants, trust realms, the PKI, the keys and the ' +
            'key-encryption key, secret destinations, the settings, and ' +
            'since #2247 the access policies, applications, federation ' +
            'relationships and every other family that decides who signs ' +
            'in, what they get or where it goes, need a sign-in within ' +
            'account.recentAuthMinutes on /admin-api, as the credential ' +
            'acts do (#2161, #2247, ASVS 5.0.0 7.5.3)',
  run: run
};
