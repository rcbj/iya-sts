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
//      `revokeHeldBy()`, a client's through `revokeFiledUnder()` with the
//      `cr:`/`cs:` keys of exactly what was taken and never `revokeWhere()`
//      (no walk of the register); ONLY A TOKEN CARRYING WHAT WAS TAKEN — a
//      role or group in its recorded claims, a permission in its scope —
//      and ISSUED BEFORE THE CHANGE is picked (rcbj on #2372); a group no
//      claim carries revokes nothing; a change naming more than one slice
//      revokes the first slice inside the write and writes the rest down as
//      a small header and one chunk per slice (a slice writes only the
//      header's cursor), which the drain finishes, holding every slice to
//      the change's instant, with ONE audit row carrying the count; a
//      header that cannot be written is audited at once (STS-OAUTH-1025);
//      a node that dies
//      holding a slice's claim leaves the row, and another node finishes it
//      once the claim lapses (rcbj on #2372); two nodes draining at once
//      revoke each subject once; a cursor moved under a slice is never
//      written back (compare and set); a claim store that cannot be asked
//      is STS-OAUTH-1023 and the row stays; a failure is logged and
//      recorded, and the change stands; the drain is a cluster realm job.
//   3. THE SERVICE, in a child process on an ephemeral loopback port, with
//      the setting `on` in development:
//      a. a person taken off a role: their access token carrying it is
//         inactive at introspection, their /admin-api token refused at the
//         gate and UserInfo refuses the access token; their refresh token
//         (which carries no roles claim) still refreshes, into a token
//         without the role; a token of theirs minted BEFORE they held the
//         role, and one minted after the change, keep working; another
//         holder's tokens keep working;
//      b. a person leaving a group: the leaver's access token carrying the
//         group refused, its refresh minting one without it; a member who
//         stays keeps theirs;
//      c. a delegated permission revoked from a client: the token carrying
//         it is inactive, the client's token without it is not;
//      d. the setting `off`: a person taken off a role keeps their tokens
//         (today's behaviour);
//      e. the index paths: `revokeWhere()` and `revokeWhereAsync()` (the
//         walks) are never called, `revokeHeldBy()` and `revokeFiledUnder()`
//         are; and the audit row carries the count;
//      f. the real pending store and claims: an instance with a slice of
//         two revokes two people's tokens in the write, leaves three
//         pending in `oauth2.authorizationRevocations` (chunks in
//         `oauth2.authorizationRevocationChunks`), and its drain revokes the
//         rest — but not a token one of them was issued after the change;
//      g. bounded reads for the client case: a delegated permission taken
//         asks only the `cs:` rows for that permission, and tests far fewer
//         records than the client was issued;
//      h. LETTER CASE: an upper-case role taken from an application and
//         from a conferring client finds the tokens that carry it;
//      i. a refresh after a delegated permission was withdrawn, which the
//         revocation did not reach, is narrowed, and refused invalid_scope
//         (STS-OAUTH-1027) when nothing would be left.
//
// **MUTATION RECORD**: `noteRoleNarrowed()` not called from
// `noteRoleChange()` turns 3a1, 3a3, 3a4, 3a6 and 3e red; the drain going on
// past a slice it could not claim turns 2l, 2m, 2n and 2p red; the drain
// writing its cursor without comparing it turns 2o red; `carries()`
// answering true turns 2d-ii, 2d-iv, 2h-ii, 2i, 3a2, 3a7 and 3b1 red; the
// issued-before test removed turns 2d-iii, 2i, 2k-iii and 3f3 red; a
// client unit asking its `c:` row for a scope turns 2c, 2i and 3g red.
// Round three (#2372's re-review): the register filing a role as spelt
// while the lookup asks the lower-cased key only (the reported bug) turns
// 2c-ii, 3h1 and 3h2 red; the refresh narrowing removed turns 3i red;
// `claimsAt` ignored turns 2d-v red; no margin turns 2d-iii and 2d-v red;
// the chunks not taken back turns 2t red; a missing chunk skipped silently
// turns 2v red; no orphan sweep turns 2u-ii and 2u-iii red.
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
const HttpStatus = require('../common/http_status');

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
// The instant every fake change is made at (the library's `now()`).
const AT = 5000000;

// A pending store shared by every "node" a test makes, one Map per realm.
// `writes` counts every `set` and `delete`, per realm, for the bounded-write
// claim; `failSet` makes every `set` throw, for STS-OAUTH-1025.
function fakeRows(options) {
  log.debug("Entering fakeRows().");
  const o = options || {};
  const realmMaps = new Map();
  const writes = { sets: 0, deletes: 0 };
  log.debug("Leaving fakeRows().");
  return {
    writes: writes,
    realmMap: function (realmId) {
      const id = String(realmId || '');
      if (!realmMaps.has(id)) {
        const map = new Map();
        const set = map.set.bind(map);
        const del = map.delete.bind(map);
        map.set = function (key, value) {
          if (o.failSet) {
            throw new Error('the store refused the write');
          }
          writes.sets++;
          return set(key, value);
        };
        map.delete = function (key) {
          writes.deletes++;
          return del(key);
        };
        realmMaps.set(id, map);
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
      revokeHeldBy: function (name, kinds, via, how, predicate) {
        if (o.throwFor === name) {
          throw new Error('the store is down');
        }
        calls.heldBy.push({ name: name, kinds: kinds,
                            predicate: predicate });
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
      // The register's own spelling of an index key, not a copy of it.
      carriedKey: require('../common/admin_stats').carriedKey,
      applicationOfToken: function (record) {
        return record.grant === 'client_credentials'
          ? String(record.client_id) : '';
      },
      // The job's doors: the same, later.
      revokeHeldByAsync: async function (name, kinds, via, how, predicate) {
        return { revoked: deps.stats.revokeHeldBy(name, kinds, via, how,
                                                  predicate),
                 rows: 1, next: null };
      },
      revokeFiledUnderAsync: async function (keys, predicate, via, how) {
        return { revoked: deps.stats.revokeFiledUnder(keys, predicate, via,
                                                      how),
                 rows: 1, next: null };
      }
    },
    rowsPerSlice: 1000,
    rows: o.rows || fakeRows({ failSet: o.failRows }),
    chunks: o.chunks || fakeRows({ failSet: o.failChunks }),
    // (rows: o.failRows makes the HEADER write throw, after the chunks.)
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
    now: function () {
      return o.clock ? o.clock.now : AT;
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

// A token record issued `ago` milliseconds before the change (negative:
// after it), with the claims a test gives it.
function issued(ago, fields) {
  log.debug("Entering issued().");
  log.debug("Leaving issued().");
  return Object.assign({ kind: 'access_token', issuedAt: AT - ago },
                       fields || {});
}

const ROLE = { roles: ['viewer'], scopes: ['https://api.example/read'] };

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
    applications: ['svc-app'], conferrers: ['web-app'], carried: ROLE,
    why: 'the role lost members' });
  t.equal(f.calls.heldBy.map(function (one) {
    return one.name;
  }).join(','), 'alice,bob',
          '2a. each person\'s tokens through revokeHeldBy() (their ' +
          'index rows)');
  t.check(f.calls.heldBy[0] &&
          f.calls.heldBy[0].kinds.indexOf('access_token') >= 0 &&
          f.calls.heldBy[0].kinds.indexOf('refresh_token') >= 0 &&
          f.calls.heldBy[0].kinds.indexOf('gnap_access_token') >= 0 &&
          f.calls.heldBy[0].kinds.indexOf('id_token') < 0,
          '2b. the kinds are the access, refresh and GNAP tokens, not the ' +
          'ID Token', JSON.stringify(f.calls.heldBy[0] &&
                                     f.calls.heldBy[0].kinds));
  t.check(f.calls.filedUnder.length === 2 &&
          f.calls.filedUnder[0].keys.join() ===
            'cr:svc-app viewer,cs:svc-app https://api.example/read' &&
          f.calls.filedUnder[1].keys.join() ===
            'cr:web-app viewer,cs:web-app https://api.example/read' &&
          f.calls.walks === 0,
          '2c. a client\'s tokens through the cr:/cs: rows of exactly what ' +
          'was taken — never its c: row — and no walk',
          JSON.stringify(f.calls.filedUnder.map(function (one) {
            return one.keys;
          })) + ' walks ' + f.calls.walks);
  const upper = { client: 'web-app', holder: 'people',
                  carried: { roles: ['REPORT_USE'] } };
  const stats = require('../common/admin_stats');
  t.check(lib.keysOf(upper).indexOf(
            stats.carriedKey('role', 'web-app', 'REPORT_USE')) >= 0 &&
          stats.carriedKey('role', 'web-app', 'REPORT_USE') ===
            'cr:web-app report_use' &&
          lib.keysOf(upper).indexOf('cr:web-app REPORT_USE') >= 0 &&
          lib.carries({ roles: ['REPORT_USE'] }, { roles: ['REPORT_USE'] }) &&
          stats.carriedKey('scope', 'c', 'Read') === 'cs:c Read',
          '2c-ii. LETTER CASE: an upper-case role (REPORT_USE) is looked up ' +
          'under the spelling the register files it under (lower case, ' +
          'admin_stats.carriedKey()) and under its old spelling for rows ' +
          'filed before; a scope keeps its case on both sides',
          JSON.stringify(lib.keysOf(upper)));
  const person = f.calls.heldBy[0].predicate;
  t.check(typeof person === 'function' &&
          person(issued(1000, { roles: ['viewer', 'editor'] })) &&
          person(issued(1000, { roles: ['Viewer'] })) &&
          person(issued(1000, { kind: 'refresh_token',
                                scope: 'openid https://api.example/read' })),
          '2d. a person\'s token carrying the role (any case), or a ' +
          'permission it authorized in its scope, is revoked');
  t.check(!person(issued(1000, { roles: ['editor'] })) &&
          !person(issued(1000, { scope: 'openid profile' })) &&
          !person(issued(1000, {})),
          '2d-ii. A TOKEN WITHOUT THE REMOVED ROLE SURVIVES: another role, ' +
          'other scopes, or nothing recorded at all');
  const M = mod.CHANGE_MARGIN_MS;
  t.check(!person(issued(-M, { roles: ['viewer'] })) &&
          !person(issued(-M - 1, { roles: ['viewer'] })) &&
          person(issued(-M + 1, { roles: ['viewer'] })) &&
          !person({ kind: 'access_token', roles: ['viewer'],
                    iat: Math.floor((AT + M) / 1000) + 5 }) &&
          person({ kind: 'access_token', roles: ['viewer'],
                   iat: Math.floor(AT / 1000) + 5 }),
          '2d-iii. A TOKEN WHOSE CLAIMS WERE READ A MARGIN AFTER THE CHANGE ' +
          'SURVIVES (claimsAt, else iat, else issuedAt); one inside the ' +
          'margin — a lagging copy of the directory — is still revoked');
  t.check(person({ kind: 'access_token', roles: ['viewer'], claimsAt: AT,
                   issuedAt: AT }) &&
          person({ kind: 'access_token', roles: ['viewer'],
                   claimsAt: AT - 5, issuedAt: AT + M + 5000 }),
          '2d-v. THE SAME MILLISECOND AND THE TOKEN IN FLIGHT: claims read ' +
          'at the change\'s instant, or read before it and recorded long ' +
          'after (signing off the event loop), are revoked — what counts is ' +
          'when the claims were read, not when the token was recorded');
  t.check(person(issued(1, { rolesUnknown: true, roles: ['a'] })) &&
          !person(issued(1, { groupsUnknown: true, roles: ['a'] })),
          '2d-vi. a token whose roles could not all be recorded (over 64) ' +
          'is treated as carrying any role; one with an unknown groups ' +
          'claim is not thereby carrying a role');
  const own = f.calls.filedUnder[0].predicate;
  const conferred = f.calls.filedUnder[1].predicate;
  t.check(own(issued(1, { client_id: 'svc-app', roles: ['viewer'],
                          grant: 'client_credentials' })) &&
          !own(issued(1, { client_id: 'svc-app', roles: ['viewer'],
                           grant: 'password' })) &&
          !own(issued(1, { client_id: 'svc-app', roles: ['other'],
                           grant: 'client_credentials' })) &&
          conferred(issued(1, { kind: 'refresh_token', client_id: 'web-app',
                                scope: 'https://api.example/read',
                                grant: 'authorization_code' })) &&
          !conferred(issued(1, { client_id: 'web-app', roles: ['viewer'],
                                 grant: 'client_credentials' })) &&
          !conferred(issued(1, { client_id: 'other', roles: ['viewer'],
                                 grant: 'password' })),
          '2d-iv. an application loses its OWN tokens carrying the role; a ' +
          'conferring client the people\'s; no other client\'s, and none ' +
          'without the role');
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
    people: [{ username: 'alice' }], carried: ROLE });
  lib.clientTokensNarrowed({ change: 'x', target: 'c', clients: ['c'],
                             carried: { scopes: ['write'] } });
  t.check(!f.calls.heldBy.length && !f.calls.filedUnder.length &&
          !f.calls.audits.length && !lib.enabledIn('r832'),
          '2f. auto in development revokes and records nothing, and ' +
          'enabledIn() says so before a choke point works anything out');

  // 2g-2h. a group no claim carries.
  f = fakeDeps({ settings: { 'groups.claim': false } });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'group', target: 'cn=g',
    people: [{ username: 'alice' }], carried: { groups: ['g', 'cn=g'] } });
  t.check(!f.calls.heldBy.length,
          '2g. a group no token carries (no groups claim, no role naming it) ' +
          'revokes nothing');
  lib.authorizationNarrowed({ change: 'group', target: 'cn=g',
    people: [{ username: 'alice' }],
    carried: { groups: ['g'], roles: ['viewer'] } });
  t.equal(f.calls.heldBy.length, 1,
          '2h. the same group named by a role revokes its leaver\'s tokens ' +
          'carrying that role');
  f = fakeDeps();
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'group', target: 'cn=G,ou=groups',
    people: [{ username: 'alice' }],
    carried: { groups: ['G', 'cn=G,ou=groups'] } });
  const grouped = f.calls.heldBy[0] && f.calls.heldBy[0].predicate;
  t.check(grouped && grouped(issued(1, { groupsUnknown: true })) &&
          grouped(issued(1, { groups: ['g', 'h'] })) &&
          grouped(issued(1, { groups: ['cn=g,ou=groups'] })) &&
          !grouped(issued(1, { groups: ['h'] })) &&
          !grouped(issued(1, { roles: ['g'] })),
          '2h-ii. a group: a token whose groups claim names it, by common ' +
          'name or DN, is revoked; one naming another group survives');

  // 2i. what applications.js hands, as plain JSON.
  f = fakeDeps();
  lib = new Cls(f.deps);
  lib.clientTokensNarrowed({ change: 'oauthDelegatedPermission remove',
    target: 'web-app', clients: ['web-app', 'other-app'],
    carried: { scopes: ['write', 'https://api.example/write'],
               audience: 'https://api.example/' } });
  const pick = f.calls.filedUnder[0] && f.calls.filedUnder[0].predicate;
  t.check(f.calls.filedUnder.length === 2 && pick &&
          f.calls.filedUnder[0].keys.join() ===
            'cs:web-app write,cs:web-app https://api.example/write' &&
          pick(issued(1, { client_id: 'web-app', scope: 'write',
                           audience: 'https://api.example/' })) &&
          !pick(issued(1, { client_id: 'web-app', scope: 'write',
                            audience: 'https://other.example/' })) &&
          !pick(issued(1, { client_id: 'web-app', scope: 'read',
                            audience: 'https://api.example/' })) &&
          pick(issued(1, { kind: 'refresh_token', client_id: 'web-app',
                           scope: 'openid https://api.example/write' })) &&
          !pick(issued(1, { kind: 'id_token', client_id: 'web-app',
                            scope: 'write',
                            audience: 'https://api.example/' })) &&
          !pick(issued(-mod.CHANGE_MARGIN_MS - 5,
                       { client_id: 'web-app', scope: 'write',
                         audience: 'https://api.example/' })),
          '2i. a permission taken from clients: each client\'s cs: rows for ' +
          'that permission, only a token whose scope holds it (an access ' +
          'token audienced to its API), never an ID Token, never one ' +
          'whose claims were read past the margin');
  t.check(lib.keysOf({ client: 'c', carried: { roles: ['viewer@app'] } })
            .join() === 'cr:c viewer@app,cr:c viewer' &&
          lib.carries({ roles: ['viewer'] }, { roles: ['viewer@app'] }),
          '2i-ii. an application role is matched by its full name and by ' +
          'the local name the roles claim carries for that application');

  // 2j. a large change: the first slice in the write, the rest a header
  // row and a chunk per slice, one audit row at the end.
  f = fakeDeps({ slice: 10 });
  lib = new Cls(f.deps);
  n = lib.authorizationNarrowed({ change: 'role', target: 'big',
                                  people: people(25),
                                  carried: { roles: ['big'] } });
  const store = f.deps.rows.realmMap('r832');
  const chunkStore = f.deps.chunks.realmMap('r832');
  const row = Array.from(store.values())[0];
  t.check(n === 20 && f.calls.heldBy.length === 10 && store.size === 1 &&
          row && row.cursor === 0 && row.chunks === 2 &&
          row.subjects === 25 && row.createdAt === AT && !row.units &&
          chunkStore.size === 2 &&
          JSON.parse(JSON.stringify(chunkStore.get(row.id + '#1')))
            .units[4].person === 'p24' &&
          f.calls.audits.length === 0 && lib.pendingIn('r832') === 1,
          '2j. a change past one slice: the first slice inside the write, ' +
          'the rest a small header (its instant, its cursor) and one chunk ' +
          'of plain JSON per slice, no audit yet',
          n + ' ' + f.calls.heldBy.length + ' ' + JSON.stringify(row || null)
            .slice(0, 200));
  const before = { sets: f.deps.chunks.writes.sets,
                   rowSets: f.deps.rows.writes.sets };
  let out = await lib.drain('r832');
  t.check(out.finished === 1 && out.slices === 2 &&
          f.calls.heldBy.length === 25 && store.size === 0 &&
          chunkStore.size === 0 && f.calls.audits.length === 1 &&
          f.calls.audits[0].detail.subjects === 25 &&
          f.calls.audits[0].detail.revoked === 50,
          '2k. the drain finishes it a slice at a time, removes the header ' +
          'and the chunks and writes ONE audit row with the whole count',
          JSON.stringify(out) + ' ' +
          JSON.stringify(f.calls.audits[0] && f.calls.audits[0].detail));
  t.check(f.deps.chunks.writes.sets === before.sets &&
          f.deps.rows.writes.sets - before.rowSets === 1,
          '2k-ii. a slice writes only the header\'s cursor (one set for two ' +
          'slices, the last deleting it) and never rewrites a chunk',
          JSON.stringify({ chunkSets: f.deps.chunks.writes.sets - before.sets,
                           rowSets: f.deps.rows.writes.sets -
                                    before.rowSets }));
  const drained = f.calls.heldBy[24].predicate;
  t.check(drained(issued(1, { roles: ['big'] })) &&
          !drained(issued(-mod.CHANGE_MARGIN_MS - 1, { roles: ['big'] })) &&
          !drained(issued(-mod.CHANGE_MARGIN_MS, { roles: ['big'] })),
          '2k-iii. THE DRAIN SKIPS A TOKEN WHOSE CLAIMS WERE READ PAST THE ' +
          'MARGIN AFTER THE CHANGE: its slices are held to the pending ' +
          'row\'s createdAt, however late they run');

  // 2l. a node dies mid-way: it claimed the slice at cursor 0 and never
  // moved the cursor. Another node's run meets the claim and waits; once
  // the claim lapses, the next run finishes the change.
  const shared = { rows: fakeRows(), chunks: fakeRows(),
                   claims: fakeClaims() };
  const a = fakeDeps({ slice: 10, rows: shared.rows, chunks: shared.chunks,
                       claims: shared.claims, idPrefix: 'a-' });
  const libA = new Cls(a.deps);
  libA.authorizationNarrowed({ change: 'role', target: 'crash',
                               people: people(30, 'c'),
                               carried: { roles: ['crash'] } });
  const crashed = Array.from(shared.rows.realmMap('r832').values())[0];
  await shared.claims.claim({ scope: mod.SLICE_SCOPE, realm: 'r832',
                              value: crashed.id + '|0',
                              ttlMs: mod.SLICE_CLAIM_MS });
  const b = fakeDeps({ slice: 10, rows: shared.rows, chunks: shared.chunks,
                       claims: shared.claims, idPrefix: 'b-' });
  const libB = new Cls(b.deps);
  out = await libB.drain('r832');
  const still = shared.rows.realmMap('r832').get(crashed.id);
  t.check(out.waiting === 1 && out.slices === 0 && still &&
          still.cursor === 0 && b.calls.heldBy.length === 0,
          '2l. a slice a dead node claimed is not done again while its claim ' +
          'holds: the run waits and the row stays',
          JSON.stringify(out));
  shared.claims.state.now += mod.SLICE_CLAIM_MS + 1;
  out = await libB.drain('r832');
  t.check(out.finished === 1 &&
          b.calls.heldBy.length === 20 &&
          shared.rows.realmMap('r832').size === 0 &&
          shared.chunks.realmMap('r832').size === 0 &&
          b.calls.audits.length === 1 &&
          b.calls.audits[0].detail.subjects === 30,
          '2m. once the claim lapses another node finishes the change from ' +
          'the cursor, and writes the audit row',
          JSON.stringify(out) + ' ' + b.calls.heldBy.length);

  // 2n. two nodes drain one realm at once: every subject is revoked once,
  // one audit row.
  const twin = { rows: fakeRows(), chunks: fakeRows(), claims: fakeClaims(),
                 calls: { heldBy: [], filedUnder: [], walks: 0, audits: [],
                          errors: [], registered: [] } };
  const one = fakeDeps({ slice: 10, rows: twin.rows, chunks: twin.chunks,
                         claims: twin.claims, calls: twin.calls,
                         idPrefix: 'x-' });
  const two = fakeDeps({ slice: 10, rows: twin.rows, chunks: twin.chunks,
                         claims: twin.claims, calls: twin.calls });
  new Cls(one.deps).authorizationNarrowed({ change: 'role', target: 'twin',
    people: people(55, 't'), carried: { roles: ['twin'] } });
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
      if (r && r.cursor === 0) {
        m.set(mover, Object.assign({}, r, { cursor: 2 }));
      }
    }
  } });
  const libC = new Cls(c.deps);
  mover = null;
  libC.authorizationNarrowed({ change: 'role', target: 'cas',
                               people: people(40, 'k'),
                               carried: { roles: ['cas'] } });
  mover = Array.from(cas.rows.realmMap('r832').values())[0].id;
  await libC.drain('r832');
  const casRow = cas.rows.realmMap('r832').get(mover);
  t.check(casRow && casRow.cursor === 2,
          '2o. a cursor another node moved during the slice is left where ' +
          'it moved it, never written back',
          JSON.stringify(casRow && casRow.cursor));

  // 2p. the claim store down: STS-OAUTH-1023, the row stays.
  const down = fakeDeps({ slice: 5 });
  const libD = new Cls(down.deps);
  libD.authorizationNarrowed({ change: 'role', target: 'down',
                               people: people(8, 'd'),
                               carried: { roles: ['down'] } });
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
             { username: 'carol' }], carried: ROLE });
  t.check(f.calls.heldBy.length === 2 && !f.calls.errors.length &&
          f.calls.audits[0] &&
          f.calls.audits[0].errorCode === 'STS-OAUTH-1022',
          '2q. a subject that cannot be revoked is on the change\'s row ' +
          'under STS-OAUTH-1022, and the others are still revoked',
          JSON.stringify(f.calls.errors));

  // 2q-ii. a run: one line however many failed, and a store that refuses
  // what is left of one change stops neither the next nor that one for good.
  const stuck = { now: AT };
  const trouble = { throwFor: 'bob', slice: 1, clock: stuck };
  f = fakeDeps(trouble);
  lib = new Cls(f.deps);
  [['first', ['ann', 'bob', 'cat']], ['second', ['dan', 'eve']],
   ['third', ['fay', 'bob']]]
    .forEach(function (one) {
      lib.authorizationNarrowed({ change: 'role', target: one[0],
        people: one[1].map(function (name) {
          return { username: name };
        }), carried: ROLE });
      stuck.now += 1;
    });
  const pendingChunks = f.deps.chunks.realmMap('r832');
  const allowed = pendingChunks.set;
  const refuse = function (all) {
    pendingChunks.set = function (key, value) {
      if (all || String(key).charAt(0) === '~') {
        throw new Error('the store refuses');
      }
      return allowed.call(pendingChunks, key, value);
    };
  };
  const reset = function () {
    f.calls.errors.length = 0;
    f.calls.audits.length = 0;
    f.calls.heldBy.length = 0;
  };
  const codesOf = function (target) {
    return f.calls.audits.filter(function (row) {
      return row.target === target;
    }).map(function (row) {
      return row.errorCode || 'done';
    }).join();
  };
  const askedOf = function (name) {
    return f.calls.heldBy.filter(function (one) {
      return one.name === name;
    }).length;
  };
  refuse(false);
  reset();
  out = await lib.drain('r832');
  t.check(out.finished === 1 && codesOf('second') === 'done' &&
          codesOf('first') === 'STS-OAUTH-1025' &&
          codesOf('third') === 'STS-OAUTH-1025' &&
          lib.pendingIn('r832') === 2 && !askedOf('cat'),
          '2q-ii. a slice whose rest the store refuses stays, once on its ' +
          'change\'s row, and the change after it is done in the same run',
          JSON.stringify([out, codesOf('first'), codesOf('second')]));
  t.check(f.calls.errors.length === 2 &&
          f.calls.errors.filter(function (x) {
            return /STS-OAUTH-1022/.test(x);
          }).length === 1,
          '2q-iii. a run says once how many could not be done',
          JSON.stringify(f.calls.errors));
  out = await lib.drain('r832');
  t.check(out.waiting === 2 && out.slices === 0,
          '2q-iv. it waits before it is tried again', JSON.stringify(out));
  // The store takes nothing at all: the slice is as it was.
  refuse(true);
  stuck.now += mod.RETRY_BASE_MS + 1;
  f.claims.state.now += mod.RETRY_BASE_MS + 1;
  reset();
  out = await lib.drain('r832');
  t.check(out.slices === 2 && out.finished === 0 &&
          codesOf('first') === 'STS-OAUTH-1025' &&
          lib.pendingIn('r832') === 2,
          '2q-v. nor is it lost where the store takes no write',
          JSON.stringify([out, codesOf('first')]));
  // The store and the register answer again, and two nodes drain at once.
  pendingChunks.set = allowed;
  trouble.throwFor = '';
  stuck.now += mod.SLICE_CLAIM_MS + 1;
  f.claims.state.now += mod.SLICE_CLAIM_MS + 1;
  reset();
  const beside = new Cls(f.deps);
  const pair = await Promise.all([lib.drain('r832'), beside.drain('r832')]);
  t.check(pair[0].finished + pair[1].finished === 2 &&
          askedOf('bob') === 2 && askedOf('cat') === 1 &&
          codesOf('first') === 'done' && codesOf('third') === 'done' &&
          lib.pendingIn('r832') === 0 && pendingChunks.size === 0,
          '2q-vi. the next run does it, each slice once with two runs at ' +
          'once, and then the rest of that change',
          JSON.stringify([pair, f.calls.heldBy, codesOf('first')]));

  // 2q-vii. nor does a realm-wide walk whose row cannot be written.
  f = fakeDeps({ slice: 1 });
  lib = new Cls(f.deps);
  lib.scanStarted({ change: 'policy-changed', target: 'walk' });
  lib.authorizationNarrowed({ change: 'role', target: 'beside',
    people: people(2, 'b'), carried: ROLE });
  const headers = f.deps.rows.realmMap('r832');
  const takes = headers.set;
  headers.set = function (key, value) {
    if (value.scan) {
      throw new Error('the store refuses');
    }
    return takes.call(headers, key, value);
  };
  out = await lib.drain('r832');
  t.check(out.finished === 1 && out.failed === 1 &&
          lib.pendingIn('r832') === 1 && f.calls.audits.some(function (row) {
    return row.target === 'beside' && !row.errorCode;
  }), '2q-vii. nor does a realm-wide walk whose row cannot be written stop ' +
      'the changes beside it', JSON.stringify(out));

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

  // 2s. the pending rows cannot be written: the first slice stands, and
  // the change is audited at once with STS-OAUTH-1025.
  f = fakeDeps({ slice: 5, failChunks: true });
  lib = new Cls(f.deps);
  n = lib.authorizationNarrowed({ change: 'role', target: 'lost',
                                  people: people(12, 'l'),
                                  carried: { roles: ['lost'] } });
  t.check(n === 10 && f.calls.heldBy.length === 5 &&
          f.deps.rows.realmMap('r832').size === 0 &&
          f.calls.audits.length === 1 &&
          f.calls.audits[0].errorCode === 'STS-OAUTH-1025' &&
          f.calls.audits[0].outcome === 'error' &&
          f.calls.audits[0].detail.subjects === 12 &&
          f.calls.errors.some(function (x) {
            return /STS-OAUTH-1025/.test(x);
          }),
          '2s. a pending row that cannot be written is audited at once ' +
          'under STS-OAUTH-1025, with what the first slice revoked',
          JSON.stringify(f.calls.audits[0] || null).slice(0, 240));

  // 2t. the header fails AFTER the chunks were written: they are taken
  // back, so nothing is left orphaned.
  f = fakeDeps({ slice: 5, failRows: true });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'role', target: 'half',
                              people: people(17, 'h'),
                              carried: { roles: ['half'] } });
  t.check(f.deps.chunks.writes.sets === 3 &&
          f.deps.chunks.realmMap('r832').size === 0 &&
          f.calls.audits[0] &&
          f.calls.audits[0].errorCode === 'STS-OAUTH-1025',
          '2t. a header that cannot be written after its chunks were: the ' +
          'chunks are taken back at once and the change audited ' +
          'STS-OAUTH-1025', JSON.stringify(f.deps.chunks.writes));

  // 2u. orphans the job removes: a chunk with no header, once older than
  // the claim's lifetime (a younger one may be a change being written).
  const clock = { now: AT };
  f = fakeDeps({ clock: clock });
  lib = new Cls(f.deps);
  const orphans = f.deps.chunks.realmMap('r832');
  orphans.set('gone#0', { id: 'gone', createdAt: AT - mod.ORPHAN_AGE_MS,
                          units: [] });
  orphans.set('young#0', { id: 'young', createdAt: AT - 10, units: [] });
  const spec2 = (function () {
    lib.registerJob();
    return f.calls.registered[0];
  })();
  t.equal(spec2.off('r832'), '',
          '2u. the job is on in a realm holding only orphaned chunks');
  out = await lib.drain('r832');
  t.check(out.orphans === 1 && !orphans.has('gone#0') &&
          orphans.has('young#0'),
          '2u-ii. the drain removes a headerless chunk older than ' +
          mod.ORPHAN_AGE_MS + ' ms and leaves a younger one',
          JSON.stringify(out));
  clock.now = AT + mod.ORPHAN_AGE_MS;
  out = await lib.drain('r832');
  t.check(out.orphans === 1 && orphans.size === 0 &&
          /nothing is waiting/.test(spec2.off('r832')),
          '2u-iii. and the younger one once it is old enough; then the job ' +
          'is off', JSON.stringify(out));

  // 2v. a chunk missing when the drain reaches it is said, coded and
  // audited — never skipped silently.
  f = fakeDeps({ slice: 5 });
  lib = new Cls(f.deps);
  lib.authorizationNarrowed({ change: 'role', target: 'holey',
                              people: people(15, 'm'),
                              carried: { roles: ['holey'] } });
  const holey = Array.from(f.deps.rows.realmMap('r832').values())[0];
  f.deps.chunks.realmMap('r832').delete(holey.id + '#0');
  out = await lib.drain('r832');
  t.check(out.finished === 1 && f.calls.heldBy.length === 10 &&
          f.calls.errors.some(function (x) {
            return /STS-OAUTH-1026/.test(x);
          }) && f.calls.audits[0] &&
          f.calls.audits[0].errorCode === 'STS-OAUTH-1026',
          '2v. a missing chunk is logged STS-OAUTH-1026, the rest is ' +
          'revoked, and the change\'s audit row carries the code',
          JSON.stringify(f.calls.audits[0] || null).slice(0, 200));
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
      return r.status === HttpStatus.OK && r.json && r.json.active === true;
    };
    const refreshes = async function (token) {
      const r = await request(port, 'POST', '/oauth2/token', {
        form: Object.assign({ grant_type: 'refresh_token',
                              refresh_token: token }, C) });
      return r.status === HttpStatus.OK;
    };
    const claimsOf = function (token) {
      try {
        return JSON.parse(Buffer.from(String(token).split('.')[1],
                                      'base64url').toString('utf8'));
      } catch (e) {
        // Not a JWT: no claims to read, which the assertion reports.
        return { parseError: e.message };
      }
    };
    const refreshed = async function (token) {
      const r = await request(port, 'POST', '/oauth2/token', {
        form: Object.assign({ grant_type: 'refresh_token',
                              refresh_token: token }, C) });
      return (r.status === HttpStatus.OK && r.json) || {};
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
    // A token of alice's minted before she held the role carries no
    // roles claim naming it, and must survive its removal.
    const aliceEarly = await grant('r832-alice');
    const wrote = roles.write(ROLE, { description: 'ASVS 8.3.2',
      users: ['r832-alice', 'r832-bob'], permissions: [] });
    note(wrote && wrote.ok, 'precondition: the role is written',
         JSON.stringify(wrote));
    const alice = await grant('r832-alice');
    const aliceApi = await grant('r832-alice',
      { scope: 'admin:read', resource: base + '/admin-api' });
    const bob = await grant('r832-bob');
    const aliceApiBefore = await adminApi(aliceApi.access_token);
    note([].concat(claimsOf(alice.access_token).roles || [])
           .indexOf(ROLE) >= 0 &&
         [].concat(claimsOf(aliceEarly.access_token).roles || [])
           .indexOf(ROLE) < 0,
         'precondition: alice\'s token carries the role, her earlier one ' +
         'does not', JSON.stringify(claimsOf(alice.access_token).roles));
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
    const renewed = await refreshed(alice.refresh_token);
    note(renewed.access_token && (await active(renewed.access_token)) &&
         [].concat(claimsOf(renewed.access_token).roles || [])
           .indexOf(ROLE) < 0,
         '3a2. her refresh token carries no roles claim and is kept: it ' +
         'refreshes into an access token WITHOUT the role',
         JSON.stringify(claimsOf(renewed.access_token || '').roles || null));
    const apiAfter = await adminApi(aliceApi.access_token);
    note(apiAfter === 401,
         '3a3. and /admin-api refuses her token at the gate', apiAfter);
    const uiAfter = await userinfo(alice.access_token);
    note(uiAfter === 401, '3a4. and UserInfo refuses her access token',
         uiAfter);
    note((await active(bob.access_token)) &&
         (await userinfo(bob.access_token)) === 200,
         '3a5. bob, still on the role, keeps his tokens');
    note((await active(aliceEarly.access_token)) &&
         (await userinfo(aliceEarly.access_token)) === 200,
         '3a7. A TOKEN WITHOUT THE REMOVED ROLE SURVIVES: alice\'s token ' +
         'minted before she held it keeps working');
    const aliceLate = await grant('r832-alice');
    note(aliceLate.access_token && (await active(aliceLate.access_token)),
         '3a8. a token minted after the change is not revoked');
    const rows = audit.list().filter(function (row) {
      return row.action === 'oauth2.authorization-change-revoked';
    });
    note(rows.length === rowsBefore + 1 && rows[0].detail &&
         Number(rows[0].detail.revoked) >= 2 && rows[0].target === ROLE,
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
    const carolRenewed = await refreshed(carol.refresh_token);
    note([].concat(claimsOf(carol.access_token).groups || [])
           .indexOf('r832-team') >= 0 &&
         !(await active(carol.access_token)) &&
         carolRenewed.access_token &&
         [].concat(claimsOf(carolRenewed.access_token).groups || [])
           .indexOf('r832-team') < 0,
         '3b1. carol left the group: her access token carrying it is ' +
         'inactive, and her refresh token mints one without it',
         JSON.stringify(claimsOf(carol.access_token).groups || null));
    note((await active(dave.access_token)) &&
         (await refreshes(dave.refresh_token)),
         '3b2. dave, still a member, keeps his');

    // --- c. a delegated permission revoked -----------------------------------
    const erinWrite = await grant('r832-erin',
      { scope: PERMISSION + ' offline_access' });
    const erinPlain = await grant('r832-erin');
    // Twenty more of the client's tokens without the permission: the
    // revocation must not read them (#2372's constant-cost rule).
    for (let i = 0; i < 20; i++) {
      await grant('r832-erin');
    }
    const clientRead = { keys: [], tested: 0 };
    const filedBefore = stats.revokeFiledUnder;
    stats.revokeFiledUnder = function (keys, predicate, via, how) {
      clientRead.keys = clientRead.keys.concat(keys);
      return filedBefore.call(stats, keys, function (record) {
        clientRead.tested++;
        return predicate(record);
      }, via, how);
    };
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
    stats.revokeFiledUnder = filedBefore;
    note((await active(erinPlain.access_token)) &&
         (await refreshes(erinPlain.refresh_token)),
         '3c2. the same person\'s token without the permission keeps working');
    note(clientRead.keys.length > 0 && clientRead.keys.every(function (k) {
      return /^c[rs]:/.test(k);
    }) && clientRead.tested <= 6,
         '3g. bounded reads: only the cs:/cr: rows of the permission taken ' +
         'were asked, and a handful of records tested — not the client\'s ' +
         'twenty-odd tokens', JSON.stringify(clientRead));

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
    for (const name of five) {
      ldap.createUser(name, { invent: false });
    }
    roles.write('r832-slices', { description: 'ASVS 8.3.2', users: five,
                                 permissions: [] });
    const sliced = [];
    for (const name of five) {
      sliced.push(await grant(name));
    }
    // The change is placed a margin less 300 ms in the past, so the five
    // tokens just minted are inside the margin (`CHANGE_MARGIN_MS`) and
    // revoked, and a token minted 1.5 s from now is past it.
    // (`iat` is whole seconds, so the token minted after waits 1.5 s.)
    const changedAt = Date.now() - revocation.CHANGE_MARGIN_MS + 300;
    small.authorizationNarrowed({ change: 'role', target: 'r832-slices',
      at: changedAt, carried: { roles: ['r832-slices'] },
      people: five.map(function (name) {
        return { username: name };
      }), why: 'a test of the pending store' });
    await new Promise(function (r) { setTimeout(r, 1500); });
    const minted = await grant('r832-g4');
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
    note([].concat(claimsOf(minted.access_token).roles || [])
           .indexOf('r832-slices') >= 0 &&
         (await active(minted.access_token)),
         '3f3. a token carrying the role but minted after the change, while ' +
         'the change waited for the drain, is not revoked by it');

    // --- h. an upper-case role, through an application and a client ----
    const SVC = 'r832-svc';
    const SVC_SECRET = 'r832-svc-secret-0123456789abcdef0123';
    applications.createApplication({ identifier: SVC,
      protocols: ['oauth2'],
      fields: { oauthClientId: SVC, oauthClientSecret: SVC_SECRET,
                oauthTokenEndpointAuthMethod: 'client_secret_post',
                oauthGrantType: ['client_credentials'] } });
    const APP_ROLE = 'R832_REPORT_USE';
    const appWrote = roles.write(APP_ROLE, { description: 'ASVS 8.3.2',
      users: [], groups: [], applications: [SVC], permissions: [] });
    const svcToken = async function () {
      const r = await request(port, 'POST', '/oauth2/token', {
        form: { grant_type: 'client_credentials', client_id: SVC,
                client_secret: SVC_SECRET } });
      return (r.json || {}).access_token || '';
    };
    const svcActive = async function (token) {
      const r = await request(port, 'POST', '/oauth2/introspect',
        { form: { token: token, client_id: SVC,
                  client_secret: SVC_SECRET } });
      return r.status === HttpStatus.OK && r.json && r.json.active === true;
    };
    const svc = await svcToken();
    note(appWrote && appWrote.ok &&
         [].concat(claimsOf(svc).roles || []).indexOf(APP_ROLE) >= 0 &&
         (await svcActive(svc)),
         'precondition: the application\'s own token carries the upper-' +
         'case role', JSON.stringify(claimsOf(svc).roles || null));
    roles.write(APP_ROLE, { description: 'ASVS 8.3.2', users: [],
                            groups: [], applications: [], permissions: [] });
    note(!(await svcActive(svc)),
         '3h1. LETTER CASE: the application taken off R832_REPORT_USE — its ' +
         'own token carrying it is found under the cr: row and revoked');
    // A conferred role is not in the roles claim (it is a fact the XACML
    // decision reads), so the conferring client's unit is driven here with
    // a token that DOES carry the upper-case role, through the real token
    // register's index: the unit noteRoleNarrowed() hands over when a
    // client stops conferring a role.
    const CONF_ROLE = 'R832_CONFERRED';
    const confWrote = roles.write(CONF_ROLE, { description: 'ASVS 8.3.2',
      users: ['r832-frank'], groups: [], applications: [],
      permissions: [] });
    const frankConf = await grant('r832-frank');
    note(confWrote && confWrote.ok &&
         [].concat(claimsOf(frankConf.access_token).roles || [])
           .indexOf(CONF_ROLE) >= 0 &&
         (await active(frankConf.access_token)),
         'precondition: a token issued through the client carries the ' +
         'upper-case role',
         JSON.stringify(confWrote) + ' ' +
         JSON.stringify(claimsOf(frankConf.access_token).roles || null));
    revocation.authorizationNarrowed({ change: 'role', target: CONF_ROLE,
      conferrers: [CLIENT], carried: { roles: [CONF_ROLE] },
      at: Date.now(), why: 'the client no longer confers the role' });
    note(!(await active(frankConf.access_token)),
         '3h2. LETTER CASE: the client no longer confers R832_CONFERRED — ' +
         'the token issued through it carrying the role is revoked');

    // --- i. a refresh narrowed when a delegated permission was withdrawn
    // and the revocation did not reach the refresh token (here: the
    // setting off, standing in for a refresh token filed under no cs: row).
    applications.updateApplication(CLIENT, {
      attribute: 'oauthDelegatedPermission', mode: 'add',
      value: PERMISSION, actor: 'r832' });
    const erinAgain = await grant('r832-erin',
      { scope: PERMISSION + ' offline_access' });
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'off');
    applications.updateApplication(CLIENT, {
      attribute: 'oauthDelegatedPermission', mode: 'remove',
      value: PERMISSION, actor: 'r832' });
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');
    const narrowedRefresh = await refreshed(erinAgain.refresh_token);
    const narrowedScope = String(claimsOf(narrowedRefresh.access_token ||
                                          '').scope || '');
    note(erinAgain.refresh_token && narrowedRefresh.access_token &&
         narrowedScope.indexOf('write') < 0 &&
         String(narrowedRefresh.scope || '').indexOf('write') < 0,
         '3i. a refresh after the delegated permission was withdrawn is ' +
         'narrowed: the new access token and the response\'s scope no ' +
         'longer carry it (RFC 6749 section 6)',
         JSON.stringify({ scope: narrowedRefresh.scope,
                          claim: narrowedScope }));

    // --- i-ii. narrowed to nothing is refused (#2372 follow-up) ---------
    applications.updateApplication(CLIENT, {
      attribute: 'oauthDelegatedPermission', mode: 'add',
      value: PERMISSION, actor: 'r832' });
    const onlyPermission = await grant('r832-erin', { scope: PERMISSION });
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'off');
    applications.updateApplication(CLIENT, {
      attribute: 'oauthDelegatedPermission', mode: 'remove',
      value: PERMISSION, actor: 'r832' });
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');
    const emptied = await request(port, 'POST', '/oauth2/token', {
      form: Object.assign({ grant_type: 'refresh_token',
                            refresh_token: onlyPermission.refresh_token },
                          C) });
    note(onlyPermission.refresh_token && emptied
      .status === HttpStatus.BAD_REQUEST &&
         emptied.json && emptied.json.error === 'invalid_scope' &&
         !emptied.json.access_token,
         '3i-ii. a refresh whose every scope was a withdrawn delegated ' +
         'permission is refused invalid_scope, never answered with an ' +
         'empty scope that reads as everything asked for',
         emptied.status + ' ' + JSON.stringify(emptied.json).slice(0, 200) +
         ' ' + JSON.stringify(Object.keys(onlyPermission)));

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
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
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
