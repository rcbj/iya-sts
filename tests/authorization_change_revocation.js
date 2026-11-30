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
//      slice revokes the first slice inside the write and writes the rest
//      down as a pending row (plain JSON, with a cursor) that the drain
//      finishes, with ONE audit row carrying the count; a node that dies
//      holding a slice's claim leaves the row, and another node finishes it
//      once the claim lapses (rcbj on #2372); two nodes draining at once
//      revoke each subject once; a cursor moved under a slice is never
//      written back (compare and set); a claim store that cannot be asked
//      is STS-OAUTH-1023 and the row stays; a failure is logged and
//      recorded, and the change stands; the drain is a cluster realm job.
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
//         are; and the audit row carries the count;
//      f. the real pending store and claims: an instance with a slice of
//         two revokes two people's tokens in the write, leaves three
//         pending in `oauth2.authorizationRevocations`, and its drain
//         revokes the rest.
//
// **MUTATION RECORD**: `noteRoleNarrowed()` not called from
// `noteRoleChange()` turns 3a1-3a4, 3a6 and 3e red; the drain going on past
// a slice it could not claim turns 2l, 2m, 2n and 2p red; the drain writing
// its cursor without comparing it turns 2o red.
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
// A pending store shared by every "node" a test makes, one Map per realm.
function fakeRows() {
  log.debug("Entering fakeRows().");
  const realmMaps = new Map();
  log.debug("Leaving fakeRows().");
  return {
    realmMap: function (realmId) {
      const id = String(realmId || '');
      if (!realmMaps.has(id)) {
        realmMaps.set(id, new Map());
      }
      return realmMaps.get(id);
    }
  };
}

// The cluster's slice claims, on a clock the test moves: a value is held
// until its lifetime lapses, as `cluster_claims.claim()` holds it.
function fakeClaims() {
  log.debug("Entering fakeClaims().");
  const held = new Map();
  const state = { now: 1000000, asked: [], down: false };
  log.debug("Leaving fakeClaims().");
  return {
    state: state,
    claim: function (opts) {
      state.asked.push(String(opts.value));
      if (state.down) {
        return Promise.resolve({ ok: false, reason: 'store',
                                 why: 'the claim store is down' });
      }
      const key = opts.scope + '|' + opts.realm + '|' + opts.value;
      const until = held.get(key);
      if (until && until > state.now) {
        return Promise.resolve({ ok: false, reason: 'used' });
      }
      held.set(key, state.now + Number(opts.ttlMs));
      return Promise.resolve({ ok: true, handle: { key: key } });
    }
  };
}

function fakeDeps(options) {
  log.debug("Entering fakeDeps().");
  const o = options || {};
  const calls = o.calls || { heldBy: [], filedUnder: [], walks: 0,
                             audits: [], errors: [], registered: [] };
  const settings = Object.assign({
    'oauth2.revokeOnAuthorizationChange': 'on', 'groups.claim': true
  }, o.settings || {});
  const claims = o.claims || fakeClaims();
  let ids = 0;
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
    realms: { DEFAULT_ID: 'default', currentId: function () {
      return 'r832';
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
        if (o.onRevoke) {
          o.onRevoke(name);
        }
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
    rows: o.rows || fakeRows(),
    claims: function () {
      return claims;
    },
    scheduler: function () {
      return {
        job: function () {
          return null;
        },
        register: function (spec) {
          calls.registered.push(spec);
        }
      };
    },
    newId: function () {
      ids++;
      return (o.idPrefix || 'row-') + ids;
    },
    slice: o.slice || 100
  };
  log.debug("Leaving fakeDeps().");
  return { deps: deps, calls: calls, claims: claims };
}

function people(n, prefix) {
  log.debug("Entering people().");
  const out = [];
  for (let i = 0; i < n; i++) {
    out.push({ username: (prefix || 'p') + i });
  }
  log.debug("Leaving people().");
  return out;
}

async function library(t) {
  log.debug("Entering library().");
  t.log.info('=== 2. the library, over fake dependencies ===');
  const mod = require('../oauth-oidc/authorization_revocation');
  const Cls = mod.AuthorizationRevocation;

  // 2a-2e. A role taken from two people, an application and a client.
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
          f.calls.audits[0].detail.subjects === 4 &&
          f.deps.rows.realmMap('r832').size === 0,
          '2e. one audit row for the change, carrying the count, and nothing ' +
          'left pending',
          n + ' ' + JSON.stringify(f.calls.audits[0] || null));

  // 2f. off: nothing.
  f = fakeDeps({ settings: { 'oauth2.revokeOnAuthorizationChange': 'auto' } });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'role', target: 'viewer',
    people: [{ username: 'alice' }] });
  lib.clientTokensNarrowed({ change: 'x', target: 'c', clients: ['c'],
                             test: { kind: 'scope', scope: 'write' } });
  t.check(!f.calls.heldBy.length && !f.calls.filedUnder.length &&
          !f.calls.audits.length,
          '2f. auto in development revokes and records nothing');

  // 2g-2h. a group no claim carries.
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

  // 2i. the tests applications.js hands, as plain JSON.
  f = fakeDeps();
  lib = new Cls(f.deps);
  lib.clientTokensNarrowed({ change: 'oauthDelegatedPermission remove',
    target: 'web-app', clients: ['web-app', 'other-app'],
    test: { kind: 'permission', base: 'https://api.example/',
            name: 'write', id: 'https://api.example/write' } });
  const pick = f.calls.filedUnder[0] && f.calls.filedUnder[0].predicate;
  const scoped = lib.predicateOf({ kind: 'scope', scope: 'admin:read' },
                                 'web-app');
  t.check(f.calls.filedUnder.length === 2 && pick &&
          pick({ kind: 'access_token', client_id: 'web-app', scope: 'write',
                 audience: 'https://api.example/' }) &&
          !pick({ kind: 'access_token', client_id: 'web-app', scope: 'write',
                  audience: 'https://other.example/' }) &&
          !pick({ kind: 'access_token', client_id: 'web-app', scope: 'read',
                  audience: 'https://api.example/' }) &&
          pick({ kind: 'refresh_token', client_id: 'web-app',
                 scope: 'openid https://api.example/write' }) &&
          !pick({ kind: 'id_token', client_id: 'web-app', scope: 'write',
                  audience: 'https://api.example/' }) &&
          scoped({ kind: 'access_token', client_id: 'web-app',
                   scope: 'openid admin:read' }) &&
          !scoped({ kind: 'access_token', client_id: 'web-app',
                    scope: 'openid' }),
          '2i. a permission or scope taken from clients: each client\'s c: ' +
          'row, only the tokens the test picks, never an ID Token');

  // 2j. a large change: the first slice in the write, the rest a pending
  // row the drain finishes, one audit row at the end.
  f = fakeDeps({ slice: 10 });
  lib = new Cls(f.deps);
  n = lib.authorizationNarrowed({ change: 'role', target: 'big',
                                  people: people(25) });
  const store = f.deps.rows.realmMap('r832');
  const row = Array.from(store.values())[0];
  t.check(n === 20 && f.calls.heldBy.length === 10 && store.size === 1 &&
          row && row.cursor === 10 && row.units.length === 25 &&
          JSON.parse(JSON.stringify(row)).units[24].person === 'p24' &&
          f.calls.audits.length === 0 && lib.pendingIn('r832') === 1,
          '2j. a change past one slice: the first slice inside the write, ' +
          'the rest written down as plain JSON with its cursor, no audit yet',
          n + ' ' + f.calls.heldBy.length + ' ' + JSON.stringify(row || null)
            .slice(0, 160));
  let out = await lib.drain('r832');
  t.check(out.finished === 1 && out.slices === 2 &&
          f.calls.heldBy.length === 25 && store.size === 0 &&
          f.calls.audits.length === 1 &&
          f.calls.audits[0].detail.subjects === 25 &&
          f.calls.audits[0].detail.revoked === 50,
          '2k. the drain finishes it a slice at a time, removes the row and ' +
          'writes ONE audit row with the whole count',
          JSON.stringify(out) + ' ' +
          JSON.stringify(f.calls.audits[0] && f.calls.audits[0].detail));

  // 2l. a node dies mid-way: it claimed the slice at cursor 10 and never
  // moved the cursor. Another node's run meets the claim and waits; once
  // the claim lapses, the next run finishes the change.
  const shared = { rows: fakeRows(), claims: fakeClaims() };
  const a = fakeDeps({ slice: 10, rows: shared.rows, claims: shared.claims,
                       idPrefix: 'a-' });
  const libA = new Cls(a.deps);
  libA.authorizationNarrowed({ change: 'role', target: 'crash',
                               people: people(30, 'c') });
  const crashed = Array.from(shared.rows.realmMap('r832').values())[0];
  await shared.claims.claim({ scope: mod.SLICE_SCOPE, realm: 'r832',
                              value: crashed.id + '|10',
                              ttlMs: mod.SLICE_CLAIM_MS });
  const b = fakeDeps({ slice: 10, rows: shared.rows, claims: shared.claims,
                       idPrefix: 'b-' });
  const libB = new Cls(b.deps);
  out = await libB.drain('r832');
  const still = shared.rows.realmMap('r832').get(crashed.id);
  t.check(out.waiting === 1 && out.slices === 0 && still &&
          still.cursor === 10 && b.calls.heldBy.length === 0,
          '2l. a slice a dead node claimed is not done again while its claim ' +
          'holds: the run waits and the row stays',
          JSON.stringify(out));
  shared.claims.state.now += mod.SLICE_CLAIM_MS + 1;
  out = await libB.drain('r832');
  t.check(out.finished === 1 &&
          b.calls.heldBy.length === 20 &&
          shared.rows.realmMap('r832').size === 0 &&
          b.calls.audits.length === 1 &&
          b.calls.audits[0].detail.subjects === 30,
          '2m. once the claim lapses another node finishes the change from ' +
          'the cursor, and writes the audit row',
          JSON.stringify(out) + ' ' + b.calls.heldBy.length);

  // 2n. two nodes drain one realm at once: every subject is revoked once,
  // one audit row.
  const twin = { rows: fakeRows(), claims: fakeClaims(),
                 calls: { heldBy: [], filedUnder: [], walks: 0, audits: [],
                          errors: [], registered: [] } };
  const one = fakeDeps({ slice: 10, rows: twin.rows, claims: twin.claims,
                         calls: twin.calls, idPrefix: 'x-' });
  const two = fakeDeps({ slice: 10, rows: twin.rows, claims: twin.claims,
                         calls: twin.calls });
  new Cls(one.deps).authorizationNarrowed({ change: 'role', target: 'twin',
    people: people(55, 't') });
  await Promise.all([new Cls(one.deps).drain('r832'),
                     new Cls(two.deps).drain('r832')]);
  const names = twin.calls.heldBy.map(function (x) {
    return x.name;
  });
  t.check(names.length === 55 && new Set(names).size === 55 &&
          twin.rows.realmMap('r832').size === 0 &&
          twin.calls.audits.length === 1,
          '2n. two nodes draining at once revoke each subject once and ' +
          'write one audit row (the slice claims)',
          names.length + ' ' + new Set(names).size + ' ' +
          twin.calls.audits.length);

  // 2o. COMPARE AND SET: the cursor moved under a slice (another node
  // advanced it) is not written back.
  const cas = { rows: fakeRows() };
  let mover = null;
  const c = fakeDeps({ slice: 10, rows: cas.rows, onRevoke: function () {
    if (mover) {
      const m = cas.rows.realmMap('r832');
      const r = m.get(mover);
      if (r && r.cursor === 10) {
        m.set(mover, Object.assign({}, r, { cursor: 30 }));
      }
    }
  } });
  const libC = new Cls(c.deps);
  mover = null;
  libC.authorizationNarrowed({ change: 'role', target: 'cas',
                               people: people(40, 'k') });
  mover = Array.from(cas.rows.realmMap('r832').values())[0].id;
  await libC.drain('r832');
  const casRow = cas.rows.realmMap('r832').get(mover);
  t.check(casRow && casRow.cursor === 30,
          '2o. a cursor another node moved during the slice is left where ' +
          'it moved it, never written back',
          JSON.stringify(casRow && casRow.cursor));

  // 2p. the claim store down: STS-OAUTH-1023, the row stays.
  const down = fakeDeps({ slice: 5 });
  const libD = new Cls(down.deps);
  libD.authorizationNarrowed({ change: 'role', target: 'down',
                               people: people(8, 'd') });
  down.claims.state.down = true;
  out = await libD.drain('r832');
  t.check(out.failed === 1 && down.deps.rows.realmMap('r832').size === 1 &&
          down.calls.errors.some(function (x) {
            return /STS-OAUTH-1023/.test(x);
          }),
          '2p. a claim store that cannot be asked is STS-OAUTH-1023 and the ' +
          'change stays for the next run', JSON.stringify(out));

  // 2q. a failure inside a slice.
  f = fakeDeps({ throwFor: 'bob' });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'role', target: 'viewer',
    people: [{ username: 'alice' }, { username: 'bob' },
             { username: 'carol' }] });
  t.check(f.calls.heldBy.length === 2 &&
          f.calls.errors.some(function (x) {
            return /STS-OAUTH-1022/.test(x);
          }) && f.calls.audits[0] &&
          f.calls.audits[0].errorCode === 'STS-OAUTH-1022',
          '2q. a subject that cannot be revoked is logged and recorded under ' +
          'STS-OAUTH-1022, and the others are still revoked',
          JSON.stringify(f.calls.errors));

  // 2r. the job.
  f = fakeDeps();
  lib = new Cls(f.deps);
  lib.registerJob();
  const spec = f.calls.registered[0];
  t.check(spec && spec.id === mod.DRAIN_JOB && spec.kind === 'cluster' &&
          spec.scope === 'realm' && typeof spec.run === 'function' &&
          /nothing is waiting/.test(spec.off('r832')),
          '2r. the drain is a cluster job per realm, off where nothing waits',
          JSON.stringify(spec && { id: spec.id, kind: spec.kind,
                                   scope: spec.scope }));
  log.debug("Leaving library().");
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

    // --- f. the real pending store and the real claims -------------------
    const small = new revocation.AuthorizationRevocation(Object.assign(
      revocation.AuthorizationRevocation.defaultDeps(), { slice: 2 }));
    const five = ['r832-g0', 'r832-g1', 'r832-g2', 'r832-g3', 'r832-g4'];
    const sliced = [];
    for (const name of five) {
      ldap.createUser(name, { invent: false });
      sliced.push(await grant(name));
    }
    small.authorizationNarrowed({ change: 'role', target: 'r832-slices',
      people: five.map(function (name) {
        return { username: name };
      }), why: 'a test of the pending store' });
    const afterWrite = [];
    for (const one of sliced) {
      afterWrite.push(await active(one.access_token));
    }
    note(afterWrite.join(',') === 'false,false,true,true,true' &&
         small.pendingIn('') === 1,
         '3f1. a slice of two: two people\'s tokens revoked in the write, ' +
         'the other three pending in the store', afterWrite.join(',') +
         ' pending ' + small.pendingIn(''));
    const drained = await small.drain('');
    const afterDrain = [];
    for (const one of sliced) {
      afterDrain.push(await active(one.access_token));
    }
    note(afterDrain.join(',') === 'false,false,false,false,false' &&
         drained.finished === 1 && small.pendingIn('') === 0,
         '3f2. the drain revokes the rest, claiming each slice, and the row ' +
         'is gone', afterDrain.join(',') + ' ' + JSON.stringify(drained));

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
