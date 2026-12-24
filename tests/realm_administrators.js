// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/realm_administrators.js — A ROSTER PER TRUST REALM BESIDE THE SERVICE'S
// (2026-09-14, ticket #32).
//
// A trust realm has console administrators of its own — `cn=admin-read` and
// `cn=admin-write` in its own `ou=groups`, and a bootstrap `admin` — confined
// to that realm, while the default realm's roster stays the SUPER administrator
// over every realm. The claims, each one a thing no request over HTTP can
// choose the state for:
//
//   1. THE ROSTER IS PER REALM. A grant named with a realm lands in that
//      realm's groups and the default realm's roster does not move; the
//      default realm is still what a caller naming no realm reads.
//   2. EVERY REALM SEEDS ITS OWN BOOTSTRAP ADMINISTRATOR, flagged and forced
//      to change its password, and its first console sign-in closes THAT
//      realm's window and no other.
//   3. A REALM'S SEEDED ACCOUNT CANNOT BE DELETED IN ITS REALM; an unflagged
//      person of the same name elsewhere can.
//   4. AUTHORITY FOLLOWS THE REALM THE PERSON SIGNED IN THROUGH
//      (`admin_views.gateStateFor()`): a default-realm identity is a service
//      authority everywhere; a realm identity is a realm authority in its
//      realm and holds nothing in any other; and a realm person who shares a
//      service administrator's NAME is asked their own realm's roster — the
//      hole #32 closed.
//   5. THE SCOPE TABLE (`admin-ui/admin_scope.ts`) refuses a realm authority
//      the service pages, actions, settings and another realm's reads, and
//      refuses a service authority nothing.
//   6. THE REALM CHOOSER (`common/realm_chooser.ts`) asks only at a bare
//      /admin or /portal of the default realm with realms defined, redirects a
//      choice to the realm's own prefix, and signs the default realm in where
//      it is.
//   7. CERTIFICATE ENROLLMENT asks the AMBIENT realm's roster of a session.
//
// In a CHILD PROCESS, for `admin_bootstrap.js`'s reason: it loads the whole
// protocol stack, creates realms and writes rosters that every other file in
// `run.js`'s one process would otherwise meet.
//
// NOT HERE: the console gate's HTTP answers, the realm token at /admin-api and
// the chooser page in a browser — those need the service's own port and were
// driven against an isolated instance; `tests/protocol/sts_admin_api_auth.js`
// and `sts_admin_api_operations.js` hold the API half over HTTP.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'realm_administrators',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.RA_ROOT;
  const OUT = process.env.RA_OUT;
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const realms = require(ROOT + '/common/realms');
    const HttpStatus = require(ROOT + '/common/http_status');
    const rbac = require(ROOT + '/admin-ui/admin_rbac');
    const scope = require(ROOT + '/admin-ui/admin_scope');
    const chooser = require(ROOT + '/common/realm_chooser');
    const views = require(ROOT + '/admin-core/admin_views');
    const oidcRp = require(ROOT + '/common/oidc_rp');
    const ldapServer = require(ROOT + '/ldap/ldap_server');
    const enrollment = require(ROOT + '/common/cert_enrollment');

    // THE CHOOSER BEFORE ANY REALM EXISTS — asked first, while there is still
    // only one realm to choose: a bare /admin signs in where it is.
    const noRealmsYet = require(ROOT + '/common/realm_chooser').decide({
      method: 'GET', originalUrl: '/admin', query: {},
      headers: { host: 'localhost' }, protocol: 'https',
      get: function () { return 'localhost'; } }, 'admin');

    const R = 'ra' + process.pid;
    const S = 'rb' + process.pid;
    const T = 'rc' + process.pid;
    realms.create({ id: R, name: 'Realm administrators' });
    realms.create({ id: S, name: 'Another realm' });
    realms.create({ id: T, name: 'A freshly seeded realm' });
    const inRealm = function (id, fn) {
      return realms.run(realms.get(id) || realms.DEFAULT_REALM, fn);
    };

    // ---------------------------------------------------------------------
    // 1. THE ROSTER IS PER REALM.
    // ---------------------------------------------------------------------
    // A CONSOLE ROLE IS GRANTED ONLY TO SOMEBODY WHO EXISTS (2026-11-11):
    // `admin_rbac.ts`'s grant() refuses a name with no entry
    // (STS-ADMIN-0920), so every person this file grants a role to is made
    // first, in the realm whose roster names them.
    const person = function (id, name) {
      return inRealm(id, function () {
        return ldapServer.createUser(name, {});
      });
    };
    person(R, 'realmboss');
    person(realms.DEFAULT_ID, 'svcboss');
    person(S, 'someone-else');
    const serviceBefore = rbac.describe();
    const granted = rbac.grant('realmboss', 'write', { via: 'test',
                                                      realm: R });
    note(granted.ok && String(granted.dn).indexOf('dc=' + R) >= 0,
         'a grant naming a realm lands in THAT realm\'s groups',
         JSON.stringify(granted.dn));
    note(rbac.describe().grantCount === serviceBefore.grantCount,
         'and the default realm\'s roster — the service\'s — does not move',
         rbac.describe().grantCount + ' against ' + serviceBefore.grantCount);
    // By MEMBERSHIP (`groups`), because a roster with nobody in it is open to
    // everybody while its window is: the default realm's is, in this child.
    note(rbac.rolesOf('realmboss', R).groups.length === 1 &&
         rbac.rolesOf('realmboss').groups.length === 0 &&
         rbac.rolesOf('realmboss', S).groups.length === 0,
         'the role is held in that realm and in no other, the default realm ' +
         'included', JSON.stringify([rbac.rolesOf('realmboss', R).groups,
                                     rbac.rolesOf('realmboss').groups]));
    const described = rbac.describe(R);
    note(described.realm === R && described.authority === 'realm' &&
         rbac.describe().authority === 'service' &&
         String(described.groupsDn).indexOf('dc=' + R) >= 0,
         'describe() says whose roster it is: the realm\'s own, or the ' +
         'service\'s for the default realm',
         JSON.stringify({ realm: described.realm,
                          authority: described.authority }));
    note(rbac.describe('no-such-realm-' + process.pid).available === false,
         'a realm that does not exist has no roster to grant anything from');

    // ---------------------------------------------------------------------
    // 2. A BOOTSTRAP ADMINISTRATOR PER REALM, AND ITS OWN WINDOW.
    // ---------------------------------------------------------------------
    // T has nobody in its roster when it is seeded; R already had a grant, so
    // its window closes at once — `seedBootstrapAdministrator()`'s
    // already-administered rule, one realm down.
    const seeded = rbac.seedBootstrapAdministrator(T);
    const state = rbac.bootstrapState(T);
    const seededR = rbac.seedBootstrapAdministrator(R);
    note(seeded.ran && seeded.created && seeded.realm === T &&
         state.seeded && !state.claimedAt &&
         rbac.rolesOf('admin', T).groups.length === 2,
         'seeding a realm makes its own `admin`, flagged, in both of its roles',
         JSON.stringify({ seeded: seeded, state: state }));
    note(seededR.ran && seededR.windowClosed === true,
         'and a realm whose roster already named somebody is seeded with its ' +
         'window closed', JSON.stringify(seededR));
    const openBefore = rbac.rolesOf('passerby', T).open;
    const defaultOpenBefore = rbac.describe().openToAnyone;
    note(openBefore === true,
         'until that account signs in, a person holding no role in the realm ' +
         'is OPEN there', String(openBefore));
    note(rbac.noteConsoleSignIn('admin', { derivedFromRealm: S },
                                realms.DEFAULT_ID) === false &&
         rbac.rolesOf('passerby', T).open === true,
         'another realm\'s `admin` signing in does not close this realm\'s ' +
         'window');
    note(rbac.noteConsoleSignIn('admin', { derivedFromRealm: T },
                                realms.DEFAULT_ID) === true,
         'the realm\'s own `admin` signing in closes it');
    note(rbac.rolesOf('passerby', T).open === false &&
         rbac.describe().openToAnyone === defaultOpenBefore,
         'after which the realm\'s roster is enforced — and the default ' +
         'realm\'s window is exactly as it was',
         JSON.stringify({ realm: rbac.rolesOf('passerby', T).open,
                          service: rbac.describe().openToAnyone }));

    // ---------------------------------------------------------------------
    // 3. THE REALM'S SEEDED ACCOUNT CANNOT BE DELETED THERE.
    // ---------------------------------------------------------------------
    const seededDn = rbac.bootstrapState(T).dn;
    const refusedDelete = inRealm(T, function () {
      return ldapServer.deletePerson(seededDn);
    });
    note(refusedDelete.ok === false && refusedDelete.reason === 'protected',
         'a realm\'s bootstrap administrator cannot be deleted in its realm',
         JSON.stringify(refusedDelete));
    const unflagged = inRealm(S, function () {
      ldapServer.createUser('admin', {});
      return ldapServer.deletePerson('uid=admin,' + ldapServer.usersDn());
    });
    note(unflagged.ok === true,
         'an unflagged person called `admin` in a realm nobody seeded is an ' +
         'ordinary person there', JSON.stringify(unflagged));

    // ---------------------------------------------------------------------
    // 4. AUTHORITY FOLLOWS THE REALM THE PERSON SIGNED IN THROUGH.
    // ---------------------------------------------------------------------
    rbac.grant('svcboss', 'write', { via: 'test' });
    const realSessionFor = oidcRp.sessionFor;
    const gateAs = function (username, fromRealm, ambient) {
      oidcRp.sessionFor = function () {
        return { id: 'test-session', user: { username: username },
                 derivedFromRealm: fromRealm === realms.DEFAULT_ID
                   ? '' : fromRealm };
      };
      try {
        return inRealm(ambient, function () {
          return views.gateStateFor({ query: {}, headers: {} });
        });
      } finally {
        oidcRp.sessionFor = realSessionFor;
      }
    };
    const svcInRealm = gateAs('svcboss', realms.DEFAULT_ID, R);
    note(svcInRealm.authority === 'service' && svcInRealm.write === true &&
         !svcInRealm.outsideRealm,
         'a service administrator is a SERVICE authority reading any realm',
         JSON.stringify({ authority: svcInRealm.authority,
                          write: svcInRealm.write }));
    const bossHome = gateAs('realmboss', R, R);
    note(bossHome.authority === 'realm' && bossHome.identityRealm === R &&
         bossHome.write === true && !bossHome.outsideRealm,
         'a realm administrator is a REALM authority in their realm',
         JSON.stringify({ authority: bossHome.authority,
                          write: bossHome.write }));
    const bossAway = gateAs('realmboss', R, realms.DEFAULT_ID);
    const bossElsewhere = gateAs('realmboss', R, S);
    note(bossAway.outsideRealm && !bossAway.read && !bossAway.write &&
         bossElsewhere.outsideRealm && !bossElsewhere.read,
         'and holds NOTHING in the default realm or another realm',
         JSON.stringify({ away: bossAway.roles,
                          elsewhere: bossElsewhere.roles }));
    // The collision: a person in realm S called `svcboss`, who holds nothing
    // in S (S's window is open only while its roster is empty — so give S's
    // roster a member first).
    rbac.grant('someone-else', 'read', { via: 'test', realm: S });
    const collision = gateAs('svcboss', S, S);
    note(collision.authority === 'realm' && collision.write !== true &&
         collision.read !== true,
         'A REALM PERSON WHO SHARES A SERVICE ADMINISTRATOR\'S NAME HOLDS ' +
         'NOTHING OF THEIRS — their own realm\'s roster is asked',
         JSON.stringify({ authority: collision.authority,
                          roles: collision.roles }));

    // ---------------------------------------------------------------------
    // 5. THE SCOPE TABLE.
    // ---------------------------------------------------------------------
    const realmState = { authority: 'realm', identityRealm: R };
    const serviceState = { authority: 'service', identityRealm: 'default' };
    const refused = function (st, p, body, query) {
      return scope.refusalFor(st, p, body || null, query || {});
    };
    // `/admin/kerberos/principals` LEFT THE SERVICE PAGES on 2026-09-15: a
    // trust realm has a Kerberos realm, a principal database and keys of its
    // own, so its people and service principals are the realm administrator's
    // to manage. What is still the service's is per SETTING — the two sockets
    // and the development trust — and is asserted below.
    note(refused(realmState, '/admin/tls/trust') &&
         refused(realmState, '/admin/persistence') &&
         !refused(realmState, '/admin/kerberos/principals') &&
         !refused(realmState, '/admin/tokens') &&
         !refused(realmState, '/admin/tlsx'),
         'service pages are refused a realm authority at a segment boundary, ' +
         'and realm pages are not');
    note(refused(realmState, '/admin/realms', { action: 'create', id: 'x' }) &&
         refused(realmState, '/admin/realms', { action: 'update', id: S }) &&
         !refused(realmState, '/admin/realms', { action: 'update', id: R }) &&
         refused(realmState, '/admin/realms', null, { realm: S }) &&
         !refused(realmState, '/admin/realms', null, { realm: R }),
         'the realm registry: no create or remove, and no other realm\'s row ' +
         'to read or change');
    note(refused(realmState, '/admin/pki', { action: 'build-root' }) &&
         refused(realmState, '/admin/pki',
                 { action: 'reissue-use-case', scope: '*service' }) &&
         ['', R, 'default', '*service'].every(function (scopeNamed) {
           return refused(realmState, '/admin/pki',
             { action: 'revoke-certificate', ca: ' root ', scope: scopeNamed,
               serialHex: '01' });
         }) &&
         !refused(realmState, '/admin/pki',
                  { action: 'revoke-certificate', ca: 'intermediate',
                    serialHex: '01' }) &&
         !refused(serviceState, '/admin/pki',
                  { action: 'revoke-certificate', ca: 'root',
                    serialHex: '01' }) &&
         !refused(realmState, '/admin/pki', { action: 'issue' }),
         'the PKI: the Root, a revocation on its list (#3174) and the ' +
         'service branches refused, a realm\'s issue and its own ' +
         'Intermediate\'s list allowed');
    note(refused(realmState, '/admin/keys/export', { key: 'tls-server' }) &&
         refused(realmState, '/admin/keys',
                 { action: 'export', key: 'tls-server' }) &&
         !refused(realmState, '/admin/keys/export', { key: 'rs256' }),
         'the TLS listener\'s private key is refused through both spellings ' +
         'of its export');
    const settings = refused(realmState, '/admin/config',
      { action: 'set-many', 'scheduler.runHistoryCount': '2',
        'admin.readGroup': 'x',
        'oauth2.accessTokenTtlS': '600' });
    note(settings && settings.code === 'STS-ADMIN-0788' &&
         settings.settings.indexOf('scheduler.runHistoryCount') >= 0 &&
         settings.settings.indexOf('admin.readGroup') >= 0 &&
         settings.settings.indexOf('oauth2.accessTokenTtlS') < 0 &&
         !refused(realmState, '/admin/config',
                  { action: 'set', key: 'oauth2.accessTokenTtlS' }) &&
         refused(realmState, '/admin/config',
                 { action: 'reset', key: 'global.mode' }) &&
         // #3175: by the member a section's Reset button names it in, and by
         // a `key` that is not a string, which the handler reads as one.
         refused(realmState, '/admin/config',
                 { action: 'reset', reset: 'global.mode' }) &&
         refused(realmState, '/admin/config',
                 { action: 'set', key: ['global.mode'] }) &&
         !refused(realmState, '/admin/config',
                  { action: 'reset', reset: 'oauth2.accessTokenTtlS' }) &&
         // A per-process row that no prefix above names: the rule reads the
         // table's own `perProcess` flag rather than a list.
         refused(realmState, '/admin/config',
                 { action: 'set', key: 'spiffe.maxRecordedConnections' }) &&
         // KERBEROS, PER KEY SINCE 2026-09-15. The rows a realm's principal
         // database is built from are the realm administrator's — it has a
         // Kerberos realm of its own — and the KDC's SOCKET is still the
         // service's. This was the `krb5.` prefix until that date, which
         // refused all of them. The development-mode trust's four settings
         // were the service's too until #430 retired them.
         !refused(realmState, '/admin/config',
                  { action: 'set', key: 'krb5.realm' }) &&
         !refused(realmState, '/admin/config',
                  { action: 'set', key: 'krb5.enabled' }) &&
         refused(realmState, '/admin/config',
                 { action: 'set', key: 'krb5.kdcPort' }),
         'settings naming the service are refused by name wherever they are ' +
         'posted, and a realm\'s own are not',
         JSON.stringify(settings && settings.settings));
    note(!refused(serviceState, '/admin/tls/trust') &&
         !refused(serviceState, '/admin/pki', { action: 'build-root' }) &&
         !refused(serviceState, '/admin/config',
                  { 'scheduler.runHistoryCount': '2' }) &&
         !refused(null, '/admin/persistence'),
         'a service authority, and a request with no authority, are refused ' +
         'nothing here');
    note(!scope.pageVisible(realmState, '/admin/secrets') &&
         scope.pageVisible(realmState, '/admin/users') &&
         scope.pageVisible(serviceState, '/admin/secrets'),
         'service pages are hidden from a realm authority\'s navigation only');

    // ---------------------------------------------------------------------
    // 5a. A RESET OF EVERY SETTING (#3175), through the route's own handler:
    // a realm's administrator keeps what only the service may change, and
    // the service's administrator does not.
    // ---------------------------------------------------------------------
    const config = require(ROOT + '/common/config');
    const adminApi = require(ROOT + '/mgmt-api/admin_api');
    const api = new adminApi.AdminApi(adminApi.AdminApi.defaultDeps());
    const CONFIG_ROUTE = '/admin-api/config/:action';
    const configEntry = adminApi.ROUTES.filter(function (entry) {
      return entry.route === CONFIG_ROUTE;
    })[0];
    const seedReset = function () {
      inRealm(R, function () {
        [config.setOverride('global.mode', 'development'),
         config.setOverride('saml.organizationName', 'Set here')].forEach(
          function (set) {
            if (!set.ok) { throw new Error(set.errors.join(' ')); }
          });
      });
    };
    // The service's row, the realm's own, and one the realm was made with.
    const sources = function () {
      return inRealm(R, function () {
        return [config.sourceOf('global.mode'),
                config.sourceOf('saml.organizationName') === 'realm',
                config.sourceOf('spiffe.workloadPort') === 'realm'];
      });
    };
    const resetAll = function (callerRealm) {
      const answer = { status: HttpStatus.OK, text: '' };
      const res = {
        locals: {}, headersSent: false,
        status: function (code) { answer.status = code; return res; },
        type: function () { return res; },
        set: function () { return res; },
        setHeader: function () { return res; },
        send: function (text) { answer.text = String(text); return res; },
        json: function (body) {
          answer.text = JSON.stringify(body);
          return res;
        },
        end: function (text) { answer.text = String(text || ''); return res; }
      };
      inRealm(R, function () {
        configEntry.handler({ method: 'POST', params: { action: 'reset-all' },
          query: {}, headers: { 'content-type': 'application/json' },
          body: '{}', path: '/config/reset-all',
          adminApiCaller: { kind: 'person', name: 'x', realm: callerRealm } },
                            res, function () {});
      });
      return answer;
    };
    seedReset();
    const before = sources();
    const byRealm = resetAll(R);
    note(JSON.stringify(before) === JSON.stringify(['realm', true, true]) &&
         byRealm.status === HttpStatus.OK &&
         JSON.stringify(sources()) === JSON.stringify(['realm', false, true]) &&
         /Kept, .*global\.mode/.test(byRealm.text),
         'a realm administrator\'s reset of everything clears the realm\'s ' +
         'own settings, keeps the service\'s and names them',
         JSON.stringify([before, sources(), byRealm]));
    // An approved reset-all runs as its requester, so it keeps the same.
    seedReset();
    const replayed = await inRealm(R, function () {
      return api.replayHeld({ operationId: 'resetAllSettings',
        route: CONFIG_ROUTE, action: 'reset-all', body: {},
        authority: 'ADMIN_WRITE',
        requester: { kind: 'person', name: 'realmboss', realm: R } },
                                 { name: 'realmtwo', authTime: 0 });
    });
    note(replayed.status === HttpStatus.OK &&
         JSON.stringify(sources()) === JSON.stringify(['realm', false, true]),
         'and so does one another administrator approved',
         JSON.stringify([replayed, sources()]));
    // The question the Security Administrator's check asks, by the real hook.
    // The setting is the whole service's, so only a reset there clears it.
    const securityChange = function (realm) {
      return inRealm(realm, function () {
        return api.securityChangeOf({ method: 'POST',
          path: '/config/reset-all', body: '{}', query: {},
          headers: { 'content-type': 'application/json' } });
      });
    };
    const unset = securityChange(realms.DEFAULT_ID);
    const groupSet = inRealm(realms.DEFAULT_ID, function () {
      return config.setOverride('admin.securityGroup', 'other-group');
    });
    const changed = securityChange(realms.DEFAULT_ID);
    const elsewhere = securityChange(R);
    inRealm(realms.DEFAULT_ID, function () {
      config.clearOverride('admin.securityGroup');
    });
    note(groupSet.ok && unset === null && changed &&
         changed.kind === 'role' && elsewhere === null,
         'a reset of everything is a Security Administrator\'s only where ' +
         'it clears a changed admin.securityGroup',
         JSON.stringify([groupSet, unset, changed, elsewhere]));
    seedReset();
    const byService = resetAll(realms.DEFAULT_ID);
    note(byService.status === HttpStatus.OK && sources()[0] !== 'realm' &&
         sources()[1] === false && !/Kept,/.test(byService.text),
         'a service administrator\'s clears the service\'s settings too',
         JSON.stringify([sources(), byService]));

    // ---------------------------------------------------------------------
    // 6. THE REALM CHOOSER.
    // ---------------------------------------------------------------------
    const ask = function (method, url, ambient, cookie) {
      const query = {};
      new URL('http://x' + url).searchParams.forEach(function (v, k) {
        query[k] = v;
      });
      return inRealm(ambient || realms.DEFAULT_ID, function () {
        return chooser.decide({ method: method, originalUrl: url, query: query,
                                headers: { host: 'localhost',
                                           cookie: cookie || '' },
                                protocol: 'https',
                                get: function () { return 'localhost'; } },
                              url.indexOf('/portal') === 0 ? 'portal'
                                                           : 'admin');
      });
    };
    const bare = ask('GET', '/admin');
    const slash = ask('GET', '/portal/');
    const chosen = ask('GET', '/admin?realm=' + R);
    const portalChosen = ask('GET', '/portal?realm=' + R);
    note(bare && bare.kind === 'page' && !bare.error &&
         slash && slash.kind === 'page',
         'a bare /admin or /portal/ in the default realm draws the chooser',
         JSON.stringify([bare, slash]));
    note(chosen && chosen.kind === 'redirect' &&
         /\/realm\/[^/]+\/admin$/.test(chosen.location) &&
         chosen.location.indexOf(R) >= 0 &&
         chosen.cookie && chosen.cookie.indexOf('sts_realm=' + R) === 0 &&
         portalChosen && /\/portal$/.test(portalChosen.location) &&
         portalChosen.cookie &&
         portalChosen.cookie.indexOf('sts_realm=' + R) === 0,
         'a realm chosen is a redirect to that realm\'s own surface, built ' +
         'from its prefix, and the choice is remembered',
         JSON.stringify([chosen, portalChosen]));
    const unknown = ask('GET', '/admin?realm=%3Cscript%3E');
    const home = ask('GET', '/admin?realm=default');
    note(home && home.kind === 'here' && home.cookie &&
         home.cookie.indexOf('sts_realm=default') === 0 &&
         home.cookie.indexOf('HttpOnly') >= 0 &&
         home.cookie.indexOf('SameSite=Lax') >= 0 &&
         unknown && unknown.kind === 'page' && !!unknown.error &&
         !unknown.cookie,
         'the default realm signs in where it is and is remembered, and an ' +
         'id that is not a realm is the page again with a sentence and ' +
         'nothing stored', JSON.stringify([home, unknown]));
    const again = ask('GET', '/admin', null, 'sts_realm=' + R);
    const againPortal = ask('GET', '/portal', null, 'sts_realm=' + R);
    note(again && again.kind === 'redirect' &&
         again.location.indexOf('/realm/' + R + '/admin') >= 0 &&
         againPortal && againPortal.kind === 'redirect' &&
         /\/portal$/.test(againPortal.location),
         'a remembered realm is the next bare visit, on both surfaces',
         JSON.stringify([again, againPortal]));
    const rememberedDefault = ask('GET', '/portal', null, 'sts_realm=default');
    note(rememberedDefault && rememberedDefault.kind === 'here',
         'a remembered default realm signs in where it is',
         JSON.stringify(rememberedDefault));
    const stale = ask('GET', '/admin', null, 'sts_realm=not-a-realm');
    note(stale && stale.kind === 'page' && !stale.error && stale.cookie &&
         stale.cookie.indexOf('Max-Age=0') >= 0 &&
         stale.cookie.indexOf('not-a-realm') < 0,
         'a cookie that names no realm is dropped and the page is drawn',
         JSON.stringify(stale));
    const unreadable = ask('GET', '/admin', null, 'sts_realm=%');
    note(unreadable && unreadable.kind === 'page' && !unreadable.error &&
         unreadable.cookie && unreadable.cookie.indexOf('Max-Age=0') >= 0 &&
         unreadable.cookie.indexOf('%') < 0,
         'a cookie that cannot be read is dropped and the page is drawn',
         JSON.stringify(unreadable));
    const overridden = ask('GET', '/admin?realm=default', null,
                           'sts_realm=' + R);
    note(overridden && overridden.kind === 'here' && overridden.cookie &&
         overridden.cookie.indexOf('sts_realm=default') === 0,
         'an explicit choice replaces what was remembered',
         JSON.stringify(overridden));
    const kept = ask('GET', '/admin?realm=no-such', null, 'sts_realm=' + R);
    note(kept && kept.kind === 'page' && !!kept.error && !kept.cookie,
         'an unknown id leaves a remembered realm alone',
         JSON.stringify(kept));
    note(noRealmsYet === null,
         'with no realm defined there is nothing to choose, and a bare ' +
         '/admin ' +
         'signs in where it is', JSON.stringify(noRealmsYet));
    note(ask('GET', '/admin/tokens') === null &&
         ask('POST', '/admin') === null &&
         ask('GET', '/admin', R) === null,
         'a deep link, a POST and a request already under a realm are not ' +
         'the chooser\'s question');
    const drawn = inRealm(realms.DEFAULT_ID, function () {
      return chooser.form({ headers: { host: 'localhost' }, protocol: 'https',
                            get: function () { return 'localhost'; } },
                          'admin', 'a <b>sentence</b>');
    });
    note(drawn.indexOf('<select') >= 0 &&
         drawn.indexOf('value="' + R + '"') >= 0 &&
         drawn.indexOf('<script') < 0 && drawn.indexOf('<b>sentence') < 0 &&
         /<button type="submit">/.test(drawn) &&
         !/<input[^>]*name="realm"/.test(drawn),
         'the chooser lists every realm in a form with a real button, no ' +
         'script, and an escaped sentence');
    const selected = inRealm(realms.DEFAULT_ID, function () {
      return chooser.form({ headers: { host: 'localhost',
                                        cookie: 'sts_realm=' + R },
                            protocol: 'https',
                            get: function () { return 'localhost'; } },
                          'admin', '');
    });
    note(selected.indexOf('value="' + R + '" selected') >= 0 &&
         !/<input[^>]*name="realm"/.test(selected),
         'a remembered realm is the option already selected');
    // THE CHOOSER IS A PAGE OF ITS OWN (2026-10-08): a whole document with
    // the form in it and nothing of either surface's frame — no sidebar, no
    // navigation, no account menu — because none of those can be used
    // before a realm is chosen.
    const req = { headers: { host: 'localhost' }, protocol: 'https',
                  get: function () { return 'localhost'; } };
    ['admin', 'portal'].forEach(function (surface) {
      const doc = inRealm(realms.DEFAULT_ID, function () {
        return chooser.page(req, surface, '');
      });
      const formHtml = inRealm(realms.DEFAULT_ID, function () {
        return chooser.form(req, surface, '');
      });
      note(/^<!DOCTYPE html>/.test(doc) &&
           doc.indexOf(formHtml) >= 0 &&
           /<h1>Choose your realm<\/h1>/.test(doc) &&
           /Choose a realm to continue/.test(doc) &&
           /<select id="realmchoice" name="realm" autofocus>/.test(doc) &&
           !/<input[^>]*name="realm"/.test(doc) &&
           !/<aside|<nav|class="side"|class="acct"|<script/.test(doc),
           '6b. the ' + surface + ' chooser is a page of its own: the form ' +
           'and a note, a large list with the focus, and no frame or script',
           doc.slice(0, 300));
    });

    // ---------------------------------------------------------------------
    // 7. ENROLLMENT ASKS THE AMBIENT REALM'S ROSTER OF A SESSION.
    // ---------------------------------------------------------------------
    const inR = inRealm(R, function () {
      return enrollment.sessionPrincipal('realmboss', 'test').admin;
    });
    const svcFromR = inRealm(R, function () {
      return enrollment.sessionPrincipal('svcboss', 'test').admin;
    });
    note(inR === true && svcFromR === false,
         'a portal session in a realm is an enrollment administrator by that ' +
         'realm\'s roster, not by a service administrator\'s name',
         JSON.stringify({ realmboss: inR, svcboss: svcFromR }));

    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'sts-realm-admins-' + process.pid + '-' +
                                     Date.now() + '.json');
  const env = Object.assign({}, process.env, {
    RA_ROOT: ROOT, RA_OUT: out, LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
    STS_SPIFFE_WORKLOAD_SOCKET_ENABLED: 'false',
    STS_SPIFFE_SERVER_SOCKET_ENABLED: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      cwd: ROOT, env: env, encoding: 'utf8', timeout: 240000,
      maxBuffer: 64 * 1024 * 1024 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // The child died before writing its findings; said below with its status.
    findings = null;
  }
  try {
    fs.rmSync(out, { force: true });
  } catch (e) {
    // A temporary file left behind is not a failed assertion.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings),
              'the child process reported its findings',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) { t.check(one.ok, one.what, one.detail); });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'realm_administrators',
  describe: 'a trust realm\'s own administrator roster beside the ' +
            'service\'s: ' +
            'per-realm grants and bootstrap, authority by sign-in realm, the ' +
            'scope table, the realm chooser and enrollment',
  run: run
};
