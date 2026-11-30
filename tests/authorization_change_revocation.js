// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authorization_change_revocation.js
//
// ===========================================================================
// AN AUTHORIZATION TAKEN AWAY REVOKES THE TOKENS THAT CARRY IT (ASVS 5.0.0
// 8.3.2, 2026-11-30). `oauth-oidc/authorization_revocation.ts` argues the
// design. What is held here:
//
//   1. THE SETTING: `mode.revokesTokensOnAuthorizationChange()` is off in
//      development and on in product, `/admin/mode` has its row, and
//      `oauth2.revokeOnAuthorizationChange` resolves `auto`, `on` and `off`.
//   2. THE LIBRARY over fake dependencies: a person's tokens through
//      `revokeHeldBy()`, a client's through `revokeFiledUnder()` with its
//      `c:` key and never `revokeWhere()` (no walk of the register); a
//      group no claim carries revokes nothing; a change naming more than one
//      slice of subjects revokes the first slice at once and the rest on
//      later turns, with ONE audit row carrying the count when the last is
//      done; a failure is logged and recorded, and the change stands.
//   3. THE SERVICE, in a child process on an ephemeral loopback port, with
//      the setting `on` in development:
//      a. a person taken off a role: their access token is inactive at
//         introspection, their refresh token refused at the refresh grant,
//         their /admin-api token refused at the gate and UserInfo refuses
//         the access token — another holder's tokens keep working;
//      b. a person leaving a group: the leaver's tokens refused, a member
//         who stays keeps theirs;
//      c. a delegated permission revoked from a client: the token carrying
//         it is inactive, the client's token without it is not;
//      d. the setting `off`: a person taken off a role keeps their tokens
//         (today's behaviour);
//      e. the index paths: `revokeWhere()` and `revokeWhereAsync()` (the
//         walks) are never called, `revokeHeldBy()` and `revokeFiledUnder()`
//         are; and the audit row carries the count.
//
// **MUTATION RECORD**: `noteRoleNarrowed()` not called from
// `noteRoleChange()` turns 3a1-3a4, 3a6 and 3e red; the library's own
// mutants are its fake-dependency checks (2a-2k).
//
// **THE CHILD** for `tests/rfc7009_revocation.js`'s reason: loading the
// protocol stack builds a certificate authority and registers every route
// on the shared app.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'authorization_change_revocation',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

const mode = require('../common/mode');
const config = require('../common/config');

// ---------------------------------------------------------------------------
// 1. THE SETTING.
// ---------------------------------------------------------------------------
function setting(t) {
  log.debug("Entering setting().");
  t.log.info('=== 1. the setting and its mode predicate ===');
  const revocation = require('../oauth-oidc/authorization_revocation');
  config.clearOverride('global.mode');
  config.clearOverride('oauth2.revokeOnAuthorizationChange');
  try {
    t.equal(mode.revokesTokensOnAuthorizationChange(), false,
            '1a. development: the predicate is off');
    t.equal(revocation.enabled(), false,
            '1b. development, auto: no revocation');
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');
    t.equal(revocation.enabled(), true, '1c. development, on: revocation');
    config.setOverride('global.mode', 'product');
    config.clearOverride('oauth2.revokeOnAuthorizationChange');
    t.equal(mode.revokesTokensOnAuthorizationChange(), true,
            '1d. product: the predicate is on');
    t.equal(revocation.enabled(), true, '1e. product, auto: revocation');
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'off');
    t.equal(revocation.enabled(), false, '1f. product, off: none');
  } finally {
    config.clearOverride('global.mode');
    config.clearOverride('oauth2.revokeOnAuthorizationChange');
  }
  const row = mode.REQUIREMENTS.filter(function (one) {
    return one.id === 'authorization-change-revocation';
  })[0];
  t.check(row && /revokeOnAuthorizationChange=auto/.test(row.product) &&
          /token-claims-change/.test(row.development) &&
          /authorization_revocation\.ts/.test(row.where),
          '1g. /admin/mode describes both modes and where',
          JSON.stringify(row || null).slice(0, 200));
  log.debug("Leaving setting().");
}

// ---------------------------------------------------------------------------
// 2. THE LIBRARY, OVER FAKE DEPENDENCIES.
// ---------------------------------------------------------------------------
function fakeDeps(options) {
  log.debug("Entering fakeDeps().");
  const o = options || {};
  const calls = { heldBy: [], filedUnder: [], walks: 0, audits: [],
                  errors: [] };
  const queue = [];
  const settings = Object.assign({
    'oauth2.revokeOnAuthorizationChange': 'on', 'groups.claim': true
  }, o.settings || {});
  const deps = {
    log: { debug: function () {}, info: function () {},
           error: function (message) {
             calls.errors.push(String(message));
           } },
    errorCodes: { tag: function (code) {
      return code + ' ';
    } },
    config: { value: function (key) {
      return settings[key];
    } },
    mode: { revokesTokensOnAuthorizationChange: function () {
      return !!o.product;
    } },
    realms: { current: function () {
      return { id: '' };
    }, run: function (realm, fn) {
      return fn();
    } },
    audit: { audit: function (event) {
      calls.audits.push(event);
    } },
    stats: {
      revokeHeldBy: function (name, kinds) {
        if (o.throwFor === name) {
          throw new Error('the store is down');
        }
        calls.heldBy.push({ name: name, kinds: kinds });
        return 2;
      },
      revokeFiledUnder: function (keys, predicate) {
        calls.filedUnder.push({ keys: keys, predicate: predicate });
        return 1;
      },
      revokeWhere: function () {
        calls.walks++;
        return 0;
      },
      applicationOfToken: function (record) {
        return record.grant === 'client_credentials'
          ? String(record.client_id) : '';
      }
    },
    later: function (fn) {
      queue.push(fn);
    }
  };
  log.debug("Leaving fakeDeps().");
  return { deps: deps, calls: calls, queue: queue };
}

function library(t) {
  log.debug("Entering library().");
  t.log.info('=== 2. the library, over fake dependencies ===');
  const mod = require('../oauth-oidc/authorization_revocation');
  const Cls = mod.AuthorizationRevocation;

  // 2a-2d. A role taken from two people, an application and a client.
  let f = fakeDeps();
  let lib = new Cls(f.deps);
  let n = lib.authorizationNarrowed({ change: 'role', target: 'viewer',
    people: [{ username: 'alice' }, { username: 'bob' }],
    applications: ['svc-app'], conferrers: ['web-app'], rolesMoved: true,
    why: 'the role lost members' });
  t.equal(f.calls.heldBy.map(function (one) {
    return one.name;
  }).join(','), 'alice,bob',
          '2a. each person\'s tokens through revokeHeldBy() (their ' +
          'index rows)');
  t.check(f.calls.heldBy[0] &&
          f.calls.heldBy[0].kinds.indexOf('access_token') >= 0 &&
          f.calls.heldBy[0].kinds.indexOf('refresh_token') >= 0 &&
          f.calls.heldBy[0].kinds.indexOf('id_token') < 0,
          '2b. the kinds are the access and refresh tokens, not the ID Token',
          JSON.stringify(f.calls.heldBy[0]));
  t.check(f.calls.filedUnder.length === 2 &&
          f.calls.filedUnder[0].keys.join() === 'c:svc-app' &&
          f.calls.filedUnder[1].keys.join() === 'c:web-app' &&
          f.calls.walks === 0,
          '2c. a client\'s tokens through its c: index row, and no walk',
          JSON.stringify(f.calls.filedUnder.map(function (one) {
            return one.keys;
          })) + ' walks ' + f.calls.walks);
  const own = f.calls.filedUnder[0].predicate;
  const conferred = f.calls.filedUnder[1].predicate;
  t.check(own({ kind: 'access_token', client_id: 'svc-app',
                grant: 'client_credentials' }) &&
          !own({ kind: 'access_token', client_id: 'svc-app',
                 grant: 'password' }) &&
          conferred({ kind: 'refresh_token', client_id: 'web-app',
                      grant: 'authorization_code' }) &&
          !conferred({ kind: 'access_token', client_id: 'web-app',
                       grant: 'client_credentials' }) &&
          !conferred({ kind: 'access_token', client_id: 'other',
                       grant: 'password' }),
          '2d. an application loses its OWN tokens; a conferring client ' +
          'the tokens people signed in through it for; no other client\'s');
  t.check(n === 6 && f.calls.audits.length === 1 &&
          f.calls.audits[0].action === 'oauth2.authorization-change-revoked' &&
          f.calls.audits[0].detail.revoked === 6 &&
          f.calls.audits[0].detail.subjects === 4,
          '2e. one audit row for the change, carrying the count',
          n + ' ' + JSON.stringify(f.calls.audits[0] || null));

  // 2f. off: nothing.
  f = fakeDeps({ settings: { 'oauth2.revokeOnAuthorizationChange': 'auto' } });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'role', target: 'viewer',
    people: [{ username: 'alice' }] });
  lib.clientTokensNarrowed({ change: 'x', target: 'c', clients: ['c'],
                             match: function () {
                               return true;
                             } });
  t.check(!f.calls.heldBy.length && !f.calls.filedUnder.length &&
          !f.calls.audits.length,
          '2f. auto in development revokes and records nothing');

  // 2g. a group no claim carries.
  f = fakeDeps({ settings: { 'groups.claim': false } });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'group', target: 'cn=g',
    people: [{ username: 'alice' }], rolesMoved: false });
  t.check(!f.calls.heldBy.length,
          '2g. a group no token carries (no groups claim, no role naming it) ' +
          'revokes nothing');
  lib.authorizationNarrowed({ change: 'group', target: 'cn=g',
    people: [{ username: 'alice' }], rolesMoved: true });
  t.equal(f.calls.heldBy.length, 1,
          '2h. the same group named by a role revokes its leaver\'s tokens');

  // 2i. the client test applications.js hands.
  f = fakeDeps();
  lib = new Cls(f.deps);
  lib.clientTokensNarrowed({ change: 'oauthDelegatedPermission remove',
    target: 'web-app', clients: ['web-app', 'other-app'],
    match: function (record) {
      return /write/.test(record.scope);
    } });
  const pick = f.calls.filedUnder[0] && f.calls.filedUnder[0].predicate;
  t.check(f.calls.filedUnder.length === 2 && pick &&
          pick({ kind: 'access_token', client_id: 'web-app',
                 scope: 'write' }) &&
          !pick({ kind: 'access_token', client_id: 'web-app',
                  scope: 'read' }) &&
          !pick({ kind: 'id_token', client_id: 'web-app', scope: 'write' }),
          '2i. a permission taken from clients: each client\'s c: row, only ' +
          'the tokens the test picks, never an ID Token');

  // 2j. slices.
  f = fakeDeps();
  lib = new Cls(f.deps);
  const many = [];
  for (let i = 0; i < mod.SLICE * 2 + 5; i++) {
    many.push({ username: 'p' + i });
  }
  n = lib.authorizationNarrowed({ change: 'role', target: 'big',
                                  people: many });
  const now = f.calls.heldBy.length;
  const audited = f.calls.audits.length;
  const done = lib.settled();
  while (f.queue.length) {
    f.queue.shift()();
  }
  t.check(now === mod.SLICE && n === mod.SLICE * 2 && audited === 0 &&
          f.calls.heldBy.length === many.length &&
          f.calls.audits.length === 1 &&
          f.calls.audits[0].detail.subjects === many.length &&
          f.calls.audits[0].detail.revoked === many.length * 2,
          '2j. a large change: the first slice inside the write, the rest ' +
          'on later turns, one audit row with the whole count',
          now + ' ' + n + ' ' + audited + ' ' + f.calls.heldBy.length + ' ' +
          JSON.stringify(f.calls.audits[0] && f.calls.audits[0].detail));

  // 2k. a failure.
  f = fakeDeps({ throwFor: 'bob' });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'role', target: 'viewer',
    people: [{ username: 'alice' }, { username: 'bob' },
             { username: 'carol' }] });
  t.check(f.calls.heldBy.length === 2 &&
          f.calls.errors.some(function (one) {
            return /STS-OAUTH-1022/.test(one);
          }) && f.calls.audits[0] &&
          f.calls.audits[0].errorCode === 'STS-OAUTH-1022',
          '2k. a subject that cannot be revoked is logged and recorded under ' +
          'STS-OAUTH-1022, and the others are still revoked',
          JSON.stringify(f.calls.errors));
  log.debug("Leaving library().");
  return done;
}

// ---------------------------------------------------------------------------
// 3. THE SERVICE, IN A CHILD.
// ---------------------------------------------------------------------------
function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.R832_ROOT;
  const OUT = process.env.R832_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function request(port, method, urlPath, opts) {
    const o = opts || {};
    return new Promise(function (resolve) {
      const body = o.form ? new URLSearchParams(o.form).toString() : '';
      const headers = Object.assign({}, o.headers || {});
      if (method !== 'GET') {
        headers['content-type'] = 'application/x-www-form-urlencoded';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: method, headers: headers },
                               function (res) {
        let text = '';
        res.on('data', function (chunk) { text += chunk; });
        res.on('end', function () {
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch (e) {
            // An empty body is not JSON. No logger in a `node -e` child, so
            // the reason travels on the result.
            parsed = { parseError: e.message };
          }
          resolve({ status: res.statusCode, headers: res.headers, text: text,
                    json: parsed });
        });
      });
      req.end(body);
    });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const applications = require(ROOT + '/common/applications');
    const config = require(ROOT + '/common/config');
    const audit = require(ROOT + '/common/audit');
    const roles = require(ROOT + '/common/roles');
    const stats = require(ROOT + '/common/admin_stats');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const revocation = require(ROOT + '/oauth-oidc/authorization_revocation');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;

    config.setOverride('oauth2.consentRequired', false);
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');
    config.setOverride('oauth2.delegatedPermissionsEnforced', true);

    // The walks are counted: none may run.
    const counted = { walks: 0, heldBy: 0, filedUnder: 0 };
    ['revokeWhere', 'revokeWhereAsync'].forEach(function (name) {
      const real = stats[name];
      stats[name] = function () {
        counted.walks++;
        return real.apply(stats, arguments);
      };
    });
    const realHeld = stats.revokeHeldBy;
    stats.revokeHeldBy = function () {
      counted.heldBy++;
      return realHeld.apply(stats, arguments);
    };
    const realFiled = stats.revokeFiledUnder;
    stats.revokeFiledUnder = function () {
      counted.filedUnder++;
      return realFiled.apply(stats, arguments);
    };

    const SECRET = 'r832-client-secret-0123456789abcdef';
    const CLIENT = 'r832-client';
    const API_BASE = 'https://api.r832.example/';
    const PERMISSION = API_BASE + 'write';
    applications.createApplication({ identifier: 'r832-api',
      protocols: ['oauth2'],
      fields: { oauthClientId: 'r832-api',
                oauthPermissionBaseUri: API_BASE,
                oauthPermission: ['write|Write to the API'] } });
    const made = applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2', 'oidc'],
      fields: { oauthClientId: CLIENT, oauthClientSecret: SECRET,
                oauthTokenEndpointAuthMethod: 'client_secret_post',
                oauthAllowedScope: ['openid', 'offline_access'],
                oauthDelegatedPermission: ['urn:sts:admin-api:admin:read',
                                           PERMISSION],
                oauthGrantType: ['password', 'refresh_token'] } });
    note(made && made.ok !== false, 'precondition: the client is registered',
         JSON.stringify(made && (made.errors || made.ok)));
    const C = { client_id: CLIENT, client_secret: SECRET };
    ['r832-alice', 'r832-bob', 'r832-carol', 'r832-dave', 'r832-erin',
     'r832-frank'].forEach(function (name) {
      ldap.createUser(name, { invent: false });
    });

    const grant = async function (username, extra) {
      const got = await request(port, 'POST', '/oauth2/token', {
        form: Object.assign({ grant_type: 'password', username: username,
                              password: 'anything',
                              scope: 'openid offline_access' }, C,
                            extra || {}) });
      return got.json || {};
    };
    const active = async function (token) {
      const r = await request(port, 'POST', '/oauth2/introspect',
        { form: Object.assign({ token: token }, C) });
      return r.status === 200 && r.json && r.json.active === true;
    };
    const refreshes = async function (token) {
      const r = await request(port, 'POST', '/oauth2/token', {
        form: Object.assign({ grant_type: 'refresh_token',
                              refresh_token: token }, C) });
      return r.status === 200;
    };
    const userinfo = async function (token) {
      const r = await request(port, 'GET', '/oauth2/userinfo',
        { headers: { authorization: 'Bearer ' + token } });
      return r.status;
    };
    const adminApi = async function (token) {
      const r = await request(port, 'GET', '/admin-api/logout',
        { headers: { authorization: 'Bearer ' + token } });
      return r.status;
    };

    // --- a. a person taken off a role ----------------------------------------
    const ROLE = 'r832-viewer';
    const wrote = roles.write(ROLE, { description: 'ASVS 8.3.2',
      users: ['r832-alice', 'r832-bob'], permissions: [] });
    note(wrote && wrote.ok, 'precondition: the role is written',
         JSON.stringify(wrote));
    const alice = await grant('r832-alice');
    const aliceApi = await grant('r832-alice',
      { scope: 'admin:read', resource: base + '/admin-api' });
    const bob = await grant('r832-bob');
    const aliceApiBefore = await adminApi(aliceApi.access_token);
    note(alice.access_token && alice.refresh_token && bob.access_token &&
         (await active(alice.access_token)) &&
         (await userinfo(alice.access_token)) === 200 &&
         aliceApiBefore === 200,
         '3a0. (a control: before the change alice\'s tokens are active, ' +
         'UserInfo and /admin-api accept them)', aliceApiBefore + ' ' +
         JSON.stringify(Object.keys(alice)));
    const rowsBefore = audit.list().filter(function (row) {
      return row.action === 'oauth2.authorization-change-revoked';
    }).length;
    roles.write(ROLE, { description: 'ASVS 8.3.2', users: ['r832-bob'],
                        permissions: [] });
    note(!(await active(alice.access_token)),
         '3a1. alice taken off the role: her access token is inactive at ' +
         'introspection, at once');
    note(!(await refreshes(alice.refresh_token)),
         '3a2. and her refresh token is refused at the refresh grant');
    const apiAfter = await adminApi(aliceApi.access_token);
    note(apiAfter === 401,
         '3a3. and /admin-api refuses her token at the gate', apiAfter);
    const uiAfter = await userinfo(alice.access_token);
    note(uiAfter === 401, '3a4. and UserInfo refuses her access token',
         uiAfter);
    note((await active(bob.access_token)) &&
         (await userinfo(bob.access_token)) === 200,
         '3a5. bob, still on the role, keeps his tokens');
    const rows = audit.list().filter(function (row) {
      return row.action === 'oauth2.authorization-change-revoked';
    });
    note(rows.length === rowsBefore + 1 && rows[0].detail &&
         Number(rows[0].detail.revoked) >= 3 && rows[0].target === ROLE,
         '3a6. one audit row for the change, with the count of tokens ' +
         'revoked', JSON.stringify(rows[0] || null).slice(0, 300));

    // --- b. a person leaving a group -----------------------------------------
    const madeGroup = ldap.createGroup('r832-team', {});
    const groupDn = (madeGroup && madeGroup.dn) || ldap.groupDnFor('r832-team');
    ldap.addGroupMember(groupDn, 'r832-carol', {});
    ldap.addGroupMember(groupDn, 'r832-dave', {});
    const carol = await grant('r832-carol');
    const dave = await grant('r832-dave');
    const held = ldap.readGroupEntry(groupDn);
    const keep = ((held && held.members) || []).filter(function (one) {
      return !/r832-carol/.test(String(one.dn || one.value || ''));
    }).map(function (one) {
      return String(one.dn || one.value);
    });
    const written = ldap.writeGroupEntry(groupDn, {
      objectClass: ['top', 'groupOfNames'], cn: ['r832-team'],
      member: keep }, 'console');
    note(written && written.ok !== false && keep.length === 1,
         'precondition: carol is taken out of the group',
         JSON.stringify(written && (written.reason || written.ok)) + ' ' +
         keep.join(';'));
    note(!(await active(carol.access_token)) &&
         !(await refreshes(carol.refresh_token)),
         '3b1. carol left the group: her access token is inactive and her ' +
         'refresh token refused');
    note((await active(dave.access_token)) &&
         (await refreshes(dave.refresh_token)),
         '3b2. dave, still a member, keeps his');

    // --- c. a delegated permission revoked -----------------------------------
    const erinWrite = await grant('r832-erin',
      { scope: PERMISSION + ' offline_access' });
    const erinPlain = await grant('r832-erin');
    note(erinWrite.access_token &&
         (await active(erinWrite.access_token)) &&
         (await active(erinPlain.access_token)),
         '3c0. (a control: a token carrying the permission, and one without ' +
         'it, both active)', JSON.stringify(erinWrite).slice(0, 200));
    const removed = applications.updateApplication(CLIENT, {
      attribute: 'oauthDelegatedPermission', mode: 'remove',
      value: PERMISSION, actor: 'r832' });
    note(removed && removed.ok, 'precondition: the grant is revoked',
         JSON.stringify(removed && (removed.errors || removed.ok)));
    note(!(await active(erinWrite.access_token)) &&
         !(await refreshes(erinWrite.refresh_token)),
         '3c1. the access token carrying the permission is inactive, and ' +
         'the refresh token whose grant named it refused');
    note((await active(erinPlain.access_token)) &&
         (await refreshes(erinPlain.refresh_token)),
         '3c2. the same person\'s token without the permission keeps working');

    // --- d. the setting off ---------------------------------------------
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'off');
    roles.write(ROLE, { description: 'ASVS 8.3.2',
                        users: ['r832-bob', 'r832-frank'], permissions: [] });
    const frank = await grant('r832-frank');
    roles.write(ROLE, { description: 'ASVS 8.3.2', users: ['r832-bob'],
                        permissions: [] });
    note((await active(frank.access_token)) &&
         (await refreshes(frank.refresh_token)),
         '3d. with the setting off, a person taken off a role keeps their ' +
         'tokens until they expire, as before');
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');

    // --- e. the index paths ---------------------------------------------
    note(counted.walks === 0 && counted.heldBy >= 2 &&
         counted.filedUnder >= 1,
         '3e. found through the index: revokeHeldBy() and ' +
         'revokeFiledUnder(), and no walk of the register',
         JSON.stringify(counted));
    await revocation.settled();

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  t.log.info('=== 3. the service, in a child process ===');
  const out = path.join(os.tmpdir(), 'r832-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', R832_ROOT: ROOT,
                           R832_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one. Reported below with its
    // exit status and stderr, which is where the reason is.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  setting(t);
  await library(t);
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'authorization change revocation',
  describe: 'ASVS 5.0.0 8.3.2: a role, a group membership or a delegated ' +
            'permission taken away revokes the tokens that carry it, ' +
            'found through the token register\'s index',
  run: run
};
