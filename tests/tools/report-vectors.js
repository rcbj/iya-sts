// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: report-vectors.js
//
// ---------------------------------------------------------------------------
// THE REPORTS' OWN GRAMMAR (#444, `rust/crates/sts-report`): query documents
// and what `report/query.ts` made of each, right or wrong; rows offered to
// `report/rows.ts` and what it kept, with ties; and results written as JSON,
// CSV and PDF by `report/formats.ts`. `tests/report_vectors.rs` reads the
// same documents and rows and has to say the same, byte for byte.
//
// Rows are drawn from a fixed sequence, so two recordings are the same.
//
// Written by `tests/tools/crypto-vectors.js` as `report-node.json`
// (`STS_ONLY=report`).
// ---------------------------------------------------------------------------

const path = require('path');

const log = require('bunyan').createLogger({ name: 'report-vectors',
  level: process.env.STS_LOG_LEVEL || 'info' });

const STAMPS = ['2026', '2026-10', '2026-10-01', '2026-10-01T00:00:00Z',
  '2026-10-01T12:30Z', '2026-10-01T12:30', '2026-10-01T12:30:15.5Z',
  '2026-10-01T12:30:15.123456Z', '2026-10-01T12:30:15+02:00',
  '2026-10-01T12:30:15-0530', '2026-10-01T24:00:00Z', '2026-10-01T24:01:00Z',
  '2026-10-01T25:00:00Z', '2026-10-01T12Z', '2026-10-01T12:30:60Z',
  '2026-10-01T12:30:15.Z', '2026-10-01T12:30:15Zjunk', '2026-02-31',
  '2026-13-01', '2026-00-10', '2026-10-32', '2026-1-2', '2026-10-1',
  '2026-10-01 12:30', '2026-10-01 12:30:15', '2026-10-01 12:30:15Z',
  '2026-10-01 12:30:15 +0200', '2026-10-01 7:05 PM', '2026-10-01 13:05 PM',
  '+002026-10-01', '-000001-10-01', '-000000-01-01', '+275760-09-13',
  '+275760-09-14', 'Thu, 01 Oct 2026 12:30:15 GMT', '1 Oct 2026',
  'Oct 1, 2026', 'October 1 2026 10:00 EST', 'Oct 1', '10/1/2026',
  '10/1/26', '10/1/70', '2026/10/01', '1/2/3', '13/13/2026', 'yesterday',
  'on 2026-10-01', 'x2026', '0', '1', '32', '99', '12345', '',
  ' 2026-10-01 ', '2026-10-01(noon)', '2026-10-01T12:30:15.123+14:00',
  '2026-10-01T12:30:15.123+24:00', '12:30', '2026-10-01 12:30:15.25',
  '2026-10-01t12:30:15z', '20261001', '20261001123015Z', '1e3', '-5', '+5',
  'Jan', 'Jan 2026', '2026 Jan', '2026-Oct-01', '01-Oct-2026',
  '2026-10-01 UTC', '2026-10-01T12:30:15 Z', '2026-10-01 12:30 GMT+2',
  '2026-10-01 12:30 GMT+02:30', '2026-10-01 12:30)', '2026.10.01'];

/**
 * The documents, each with the parameters a saved definition would give.
 *
 * @returns {any[]} `[document, parameters]`
 */
function documents() {
  log.debug("Entering documents().");
  const users = function (more) {
    log.debug("Entering users().");
    log.debug("Leaving users().");
    return Object.assign({ source: 'users', select: ['username'] }, more);
  };
  const where = function (node, parameters) {
    log.debug("Entering where().");
    log.debug("Leaving where().");
    return [users({ where: node }), parameters];
  };
  const leaf = { op: 'eq', field: 'username', value: 'ann' };
  const nested = function (depth) {
    log.debug("Entering nested().");
    let out = leaf;
    for (let i = 1; i < depth; i++) {
      out = { op: 'not', arg: out };
    }
    log.debug("Leaving nested().");
    return out;
  };
  const many = function (n, make) {
    log.debug("Entering many().");
    log.debug("Leaving many().");
    return Array.from({ length: n }, function (_one, i) {
      return make(i);
    });
  };
  const text = function (i) {
    log.debug("Entering text().");
    log.debug("Leaving text().");
    return 'f' + i;
  };
  const whole = ['x', null, 7, true, [], [users({})], {},
    { query: 'SELECT 1' }, users({ query: 'x' }), users({ sources: [] }),
    users({ offset: 5 }), users({ '': 1 }), { select: ['username'] },
    { source: null }, { source: '' }, { source: ['users'] }, { source: 5 },
    { source: 'nothing' }, { source: 'unbounded', select: ['a'] },
    { source: 'unbounded', select: ['a'], mode: 'sync' },
    { source: 'unbounded', select: ['a'], limit: 600 }, users({}),
    { source: 'users' }, users({ select: null }), users({ select: [] }),
    users({ select: 'username' }), users({ select: {} }),
    users({ select: [''] }), users({ select: [5] }), users({ select: [null] }),
    users({ select: ['username', 'username'] }),
    users({ select: ['username', 'username', 5] }),
    users({ select: many(64, text) }), users({ select: many(65, text) }),
    users({ select: many(65, function () {
      return 'username';
    }) }), users({ select: ['userPassword'] }),
    users({ select: ['userPassword'], limit: 1e9 }),
    users({ select: ['username', 'mail', 'memberOf'] })];
  ['json', 'csv', 'pdf', 'xml', '', null, 5].forEach(function (format) {
    whole.push(users({ format: format }));
  });
  ['sync', 'async', 'auto', 'now', null].forEach(function (mode) {
    whole.push(users({ mode: mode }));
    [500, 501, 100000, 100001].forEach(function (limit) {
      whole.push(users({ mode: mode, limit: limit }));
    });
  });
  ['en', 'es-MX', 'zh-Hans', 'fil', 'e', 'english', 'en_US', '', null, 5,
   'en-', 'en-a', 'en-abcdefghi', 'en-ab-cd-ef-gh-ij-kl-mn-op-qr-st-uv-wx',
   'EN'].forEach(function (locale) {
    whole.push(users({ locale: locale }));
  });
  ['count', 'sum', null, 5].forEach(function (aggregate) {
    whole.push(users({ aggregate: aggregate }));
    whole.push({ source: 'users', aggregate: aggregate });
  });
  [0, -1, 1, 1.5, '5', null, 1e300, 9007199254740991, 9007199254740993, 2000,
   2001].forEach(function (limit) {
    whole.push(users({ limit: limit }), users({ limit: limit,
                                                format: 'pdf' }));
  });
  const counted = function (more) {
    log.debug("Entering counted().");
    log.debug("Leaving counted().");
    return Object.assign({ source: 'users', aggregate: 'count' }, more);
  };
  whole.push(users({ groupBy: ['status'] }), users({ groupBy: [] }),
    counted({ groupBy: ['status'] }), counted({ groupBy: ['username'] }),
    counted({ groupBy: ['nothing'] }), counted({ groupBy: null }),
    counted({ groupBy: 5 }), counted({ groupBy: many(9, text) }),
    counted({ groupBy: ['status', 'status'] }),
    counted({ groupBy: ['status'], select: ['status'] }),
    counted({ groupBy: ['status'], select: ['username'] }),
    counted({ select: ['status'] }),
    counted({ orderBy: [{ field: 'status', dir: 'asc' }] }),
    counted({ groupBy: ['status'],
              orderBy: [{ field: 'status', dir: 'desc' }] }),
    counted({ groupBy: ['status'],
              orderBy: [{ field: 'username', dir: 'desc' }] }),
    counted({ groupBy: ['status'],
              orderBy: [{ field: 'count', dir: 'desc' }] }));
  const by = { field: 'username', dir: 'asc' };
  [[by], [by, by], [], null, 5, {}, ['username'], [null], [{}],
   [{ field: 'username' }], [{ dir: 'asc' }], [{ field: '', dir: 'asc' }],
   [{ field: 5, dir: 'asc' }], [{ field: 'username', dir: 'up' }],
   [{ field: 'username', dir: null }], [{ field: null, dir: 'asc' }],
   [{ field: 'username', dir: 'asc', nulls: 'last' }],
   [{ field: '', dir: 'asc', nulls: 'last' }], [by, 5],
   [{ field: 'nothing', dir: 'asc' }], [{ field: 'memberOf', dir: 'asc' }],
   many(9, function (i) {
     return { field: 'f' + i, dir: 'asc' };
   }), many(8, function (i) {
     return { field: 'f' + i, dir: 'asc' };
   }), many(9, function () {
     return 5;
   })].forEach(function (order) {
    whole.push(users({ orderBy: order }));
  });
  whole.push({ source: 'groups', select: ['members'],
               orderBy: [{ field: 'members', dir: 'asc' }] });
  const out = whole.map(function (one) {
    return [one, null];
  });
  [undefined, null, 'x', 5, [], {}, { op: 5 }, { op: 'nor' }, leaf,
   nested(8), nested(9), { op: 'and' }, { op: 'and', args: [] },
   { op: 'and', args: leaf }, { op: 'and', args: [leaf] },
   { op: 'or', args: [leaf, null] }, { op: 'or', args: [leaf, 5] },
   { op: 'and', args: many(16, function () {
     return leaf;
   }) }, { op: 'and', args: many(17, function () {
     return leaf;
   }) }, { op: 'and', args: [leaf], field: 'username' },
   { op: 'and', args: [], field: 'username' }, { op: 'not' },
   { op: 'not', arg: null }, { op: 'not', arg: 5 }, { op: 'not', arg: leaf },
   { op: 'not', arg: leaf, args: [] }, { op: 'isNull' },
   { op: 'isNull', field: '' }, { op: 'isNull', field: 5 },
   { op: 'isNull', field: 'mail' }, { op: 'isNull', field: 'nothing' },
   { op: 'isNull', field: 'mail', value: 1 },
   { op: 'eq', field: 'username' }, { op: 'eq', value: 'x' },
   { op: 'eq', field: 5, value: 'x' }, { op: 'eq', field: '', value: 'x' },
   { op: 'eq', field: 'username', value: 'x', param: 'p' },
   { op: 'eq', field: 'username', value: 'x', more: 1 },
   { op: 'eq', field: 'nothing', value: 'x' },
   { op: 'lt', field: 'username', value: 'x' },
   { op: 'like', field: 'username', value: 'x' },
   { op: 'eq', field: 'username', value: 5 },
   { op: 'eq', field: 'username', value: null },
   { op: 'eq', field: 'username', value: { a: 1 } },
   { op: 'eq', field: 'username', value: '' },
   { op: 'eq', field: 'factors', value: '5' },
   { op: 'ge', field: 'factors', value: 2 },
   { op: 'eq', field: 'hasPassword', value: 'true' },
   { op: 'eq', field: 'hasPassword', value: true },
   { op: 'lt', field: 'hasPassword', value: true },
   { op: 'in', field: 'hasPassword', value: [true] },
   { op: 'in', field: 'username', value: 'x' },
   { op: 'in', field: 'username', value: [] },
   { op: 'in', field: 'username', value: ['a', 'b'] },
   { op: 'in', field: 'username', value: ['a', 5] },
   { op: 'in', field: 'username', value: ['a', {}] },
   { op: 'in', field: 'username', value: many(50, text) },
   { op: 'in', field: 'username', value: many(51, text) },
   { op: 'ge', field: 'createdAt', value: 5 },
   { op: 'ge', field: 'createdAt', value: true },
   { op: 'ge', field: 'createdAt', value: '2026-10-01' + ' '.repeat(40) },
   { op: 'eq', field: 'username', param: 'p' }].forEach(function (node) {
    out.push(where(node, null));
  });
  STAMPS.forEach(function (stamp) {
    out.push(where({ op: 'ge', field: 'createdAt', value: stamp }, null));
  });
  const named = function (name, op) {
    log.debug("Entering named().");
    log.debug("Leaving named().");
    return { op: op || 'eq', field: 'username', param: name };
  };
  [[named('p'), { p: 'ann' }], [named('p'), {}], [named('p'), { p: 5 }],
   [named('p'), { p: null }], [named(''), { '': 'x' }], [named(5), { 5: 'x' }],
   [named('n'.repeat(64)), { ['n'.repeat(64)]: 'x' }],
   [named('n'.repeat(65)), { ['n'.repeat(65)]: 'x' }],
   [named('p', 'in'), { p: ['a', 'b'] }], [named('p', 'in'), { p: 'a' }],
   [named('p', 'in'), { p: [] }], [named('p', 'in'), { p: ['a', 5] }],
   [Object.assign(named('p'), { more: 1 }), { p: 'x' }],
   [{ op: 'eq', param: 'p' }, { p: 'x' }],
   [{ op: 'isNull', field: 'mail', param: 'p' }, { p: 'x' }],
   [{ op: 'and', args: [named('p'), named('q')] }, { p: 'a', q: 'b' }],
   [named('constructor'), {}], [named('toString'), {}],
   [leaf, { p: 'x' }]].forEach(function (one) {
    out.push(where(one[0], one[1]));
  });
  log.debug("Leaving documents().");
  return out;
}

/**
 * Rows of the users source, from a fixed sequence.
 *
 * @param {number} count - how many
 * @returns {any[]} the rows
 */
function people(count) {
  log.debug("Entering people().");
  let seed = 7;
  const draw = function (n) {
    log.debug("Entering draw().");
    seed = (seed * 48271) % 2147483647;
    log.debug("Leaving draw().");
    return seed % n;
  };
  const names = ['ann', 'Bob', 'zoé', '=cmd', '+1', '-2', '@x', 'a,b',
    'say "hi"', 'two\nlines', 'cr\rhere', '\ttab', '𝒳', '\uffee', '', 'Ädam',
    'long '.repeat(30), 'x'.repeat(300), '(paren\\)', '中文'];
  const out = [];
  for (let i = 0; i < count; i++) {
    const row = {
      username: names[draw(names.length)],
      status: ['active', 'locked'][draw(2)],
      createdAt: [null, '2026-10-0' + (1 + draw(9)) + 'T00:00:00Z',
        '2026-10-01T0' + draw(10) + ':00:00.000Z'][draw(3)],
      factors: [0, 1, 2, 1.5, -3, 1e21, 1e-7, 12345678901][draw(8)],
      hasPassword: draw(2) === 1,
      memberOf: ['', 'staff', 'staff, admins', 'admins, staff, dev',
        'staffers'][draw(5)]
    };
    if (draw(4) === 0) {
      delete row.factors;
    }
    row.mail = draw(5) === 0 ? null : 'p' + draw(6) + '@example.com';
    out.push(row);
  }
  log.debug("Leaving people().");
  return out;
}

/**
 * The documents whose rows are kept and written.
 *
 * @returns {any[]} the documents
 */
function reads() {
  log.debug("Entering reads().");
  const all = ['username', 'status', 'createdAt', 'factors', 'hasPassword',
               'memberOf', 'mail'];
  const users = function (more) {
    log.debug("Entering users().");
    log.debug("Leaving users().");
    return Object.assign({ source: 'users', select: all }, more);
  };
  const out = [users({}), users({ limit: 3 }), users({ select: ['mail'] })];
  [['username', 'asc'], ['username', 'desc'], ['factors', 'asc'],
   ['factors', 'desc'], ['createdAt', 'asc'], ['createdAt', 'desc'],
   ['status', 'asc'], ['hasPassword', 'desc']].forEach(function (by) {
    [1, 5, 40, 500].forEach(function (limit) {
      out.push(users({ limit: limit,
                       orderBy: [{ field: by[0], dir: by[1] }] }));
    });
  });
  out.push(users({ limit: 17, orderBy: [{ field: 'status', dir: 'desc' },
    { field: 'factors', dir: 'asc' }] }));
  // Ordered by a field that is not selected: the kept row has none of it.
  out.push({ source: 'users', select: ['mail'], limit: 9,
             orderBy: [{ field: 'username', dir: 'asc' }] });
  const leaf = function (op, field, value) {
    log.debug("Entering leaf().");
    log.debug("Leaving leaf().");
    return { op: op, field: field, value: value };
  };
  [leaf('eq', 'username', 'ann'), leaf('ne', 'username', 'ann'),
   leaf('in', 'username', ['ann', 'zoé']), leaf('contains', 'username', 'o'),
   leaf('contains', 'username', ''), leaf('startsWith', 'username', '='),
   leaf('eq', 'memberOf', 'staff'), leaf('ne', 'memberOf', 'staff'),
   leaf('in', 'memberOf', ['dev', '']), leaf('contains', 'memberOf', 'f, a'),
   leaf('eq', 'memberOf', ''), leaf('lt', 'factors', 1),
   leaf('le', 'factors', 1), leaf('gt', 'factors', 1),
   leaf('ge', 'factors', 1.5), leaf('eq', 'factors', 1),
   leaf('ne', 'factors', 1), leaf('in', 'factors', [0, 2]),
   leaf('eq', 'hasPassword', true), leaf('ne', 'hasPassword', true),
   leaf('eq', 'createdAt', '2026-10-01'),
   leaf('ne', 'createdAt', '2026-10-01'),
   leaf('lt', 'createdAt', '2026-10-03'),
   leaf('ge', 'createdAt', '3 Oct 2026'),
   leaf('gt', 'createdAt', 1790812800000),
   { op: 'isNull', field: 'mail' }, { op: 'isNull', field: 'username' },
   { op: 'not', arg: { op: 'isNull', field: 'factors' } },
   { op: 'not', arg: null }, { op: 'or', args: [leaf('eq', 'status', 'locked'),
     leaf('eq', 'username', 'ann')] },
   { op: 'and', args: [leaf('eq', 'status', 'locked'),
     leaf('gt', 'factors', 0)] }].forEach(function (node) {
    out.push(users({ where: node }));
    out.push({ source: 'users', aggregate: 'count', where: node });
  });
  [['status'], ['hasPassword'], ['status', 'hasPassword'],
   []].forEach(function (by) {
    out.push({ source: 'users', aggregate: 'count', groupBy: by });
    out.push({ source: 'users', aggregate: 'count', groupBy: by, limit: 2,
               orderBy: by.map(function (field) {
                 return { field: field, dir: 'desc' };
               }) });
  });
  out.push({ source: 'users', aggregate: 'count', select: ['status'],
             groupBy: ['hasPassword', 'status'] });
  log.debug("Leaving reads().");
  return out;
}

/**
 * What the rights ask of the policy, and what they make of its answer: each
 * act of `report/rights.ts` with the gate permitting and refusing, over
 * registers that are not there but answer as given.
 *
 * @param {string} root - the repository
 * @returns {any[]} the acts
 */
function rightsOf(root) {
  log.debug("Entering rightsOf().");
  const real = function (name) {
    log.debug("Entering real().");
    log.debug("Leaving real().");
    return require(path.join(root, name));
  };
  const gate = real('common/access_gate');
  const roles = real('common/role_permissions');
  const helpers = real('common/helpers');
  const rights = real('report/rights');
  const kept = [gate.check, roles.effectiveRoles, roles.heldRoles,
                helpers.nameForSubject];
  let asked = [];
  let permits = true;
  let held = null;
  gate.check = function (question) {
    asked.push(JSON.parse(JSON.stringify(question)));
    return { allowed: permits, why: permits ? '' : 'refused' };
  };
  roles.effectiveRoles = function () {
    return held;
  };
  roles.heldRoles = function (_who, realm) {
    return { all: (held.byRealm || {})[realm || 'default'] || [],
             configured: (held.byRealm || {})[realm || 'default'] || [] };
  };
  helpers.nameForSubject = function (subject) {
    return ({ 'urn:uuid:1': 'ann' })[subject] || '';
  };
  const who = function (more) {
    log.debug("Entering who().");
    log.debug("Leaving who().");
    return Object.assign({ subject: 'urn:uuid:1', username: 'ann',
      kind: 'user', roles: ['REPORT_USE', 'EVERYONE'], scope: 'report:use',
      clientId: 'sts-report', realm: '' }, more);
  };
  const callers = [who({}), who({ roles: ['REPORT_ADMIN'] }),
    who({ realm: 'default' }), who({ kind: 'application', subject: 'app-1',
      username: 'app-1', roles: ['REPORT_ADMIN'] })];
  const row = { id: 'd1', owner: 'urn:uuid:2',
    groups: ['CN=Staff, ou=Groups,dc=Example,dc=com', ''],
    document: { source: 'users' } };
  const job = { id: 'j1', owner: 'urn:uuid:3', source: 'users' };
  const plain = { kind: 'definition', owner: row.owner, groups: row.groups };
  const out = [];
  const note = function (act, given, run) {
    log.debug("Entering note().");
    [true, false].forEach(function (allowed) {
      permits = allowed;
      asked = [];
      const answer = run();
      out.push({ act: act, given: given, permits: allowed, held: held,
                 asked: asked, answer: answer === undefined ? null : answer });
    });
    log.debug("Leaving note().");
  };
  callers.forEach(function (one) {
    note('admin', { who: one }, function () {
      return rights.isAdmin(one);
    });
    ['GET', 'POST', 'DELETE'].forEach(function (method) {
      note('reach', { who: one, method: method }, function () {
        return rights.mayReach(one, method).allowed;
      });
    });
    note('see', { who: one, row: row }, function () {
      return rights.canSee(one, row);
    });
    note('run', { who: one, row: row }, function () {
      return rights.canRun(one, row);
    });
    note('edit', { who: one, row: row }, function () {
      return rights.canEdit(one, row);
    });
    note('editJob', { who: one, job: job }, function () {
      return rights.canEdit(one, { kind: 'job', owner: job.owner });
    });
    [null, row].forEach(function (definition) {
      note('seeJob', { who: one, job: job, definition: definition },
           function () {
             return rights.canSeeJob(one, job, definition);
           });
    });
    ['users', 'auditEvents', 'credentialHolders', ''].forEach(
      function (source) {
        [null, plain].forEach(function (object) {
          ['write', 'run', 'read'].forEach(function (action) {
            note('source', { who: one, action: action, source: source,
                             object: object }, function () {
              return rights.sourceRefusal(one, action, object, source);
            });
          });
        });
      });
  });
  const claims = [{ sub: 'urn:uuid:1', client_id: 'sts-report' },
    { sub: 'urn:uuid:1', client_id: 'sts-report', username: 'old-name' },
    { sub: 'urn:uuid:9' }, { sub: 'urn:sts:client:app', client_id: 'app' },
    { sub: 'app', client_id: 'app' }];
  const effective = [
    { roles: ['REPORT_USE'], withdrawn: [], why: '',
      subject: { kind: 'user' } },
    { roles: ['REPORT_USE'], withdrawn: ['other:one'], why: 'w',
      subject: { kind: 'application' } },
    { roles: [], withdrawn: ['report:use', 'x', 'report:read'],
      why: 'ann holds no role', subject: { kind: 'user' } }];
  effective.forEach(function (one) {
    held = one;
    claims.forEach(function (c) {
      note('caller', { claims: c, carried: ['report:use', 'x'] },
           function () {
             return rights.callerOf(c, ['report:use', 'x']);
           });
    });
  });
  const owned = function (more) {
    log.debug("Entering owned().");
    log.debug("Leaving owned().");
    return Object.assign({ owner: 'urn:uuid:1', ownerKind: 'user',
      ownerRealm: '', groups: [], document: { source: 'users' } }, more);
  };
  [['REPORT_USE'], ['REPORT_ADMIN'], [], ['ADMIN_READ']].forEach(
    function (all) {
      held = { byRealm: { default: all } };
      [owned({}), owned({ owner: 'urn:uuid:9' }),
       owned({ owner: 'urn:sts:client:app', ownerKind: 'application' }),
       owned({ document: { source: 'auditEvents' } }),
       owned({ ownerRealm: 'default' }), owned({ ownerRealm: 'gone' }),
       owned({ document: {} })].forEach(function (definition) {
        note('owner', { definition: definition }, function () {
          return rights.ownerMayRun(definition);
        });
      });
      note('service', { name: 'ann' }, function () {
        return rights.serviceAdministrator('ann');
      });
    });
  [gate.check, roles.effectiveRoles, roles.heldRoles,
   helpers.nameForSubject] = kept;
  log.debug("Leaving rightsOf().");
  return out;
}

/**
 * Everything of the set.
 *
 * @param {string} root - the repository
 * @returns {Promise<any>} the vectors
 */
async function build(root) {
  log.debug("Entering build().");
  const mod = function (name) {
    log.debug("Entering mod().");
    log.debug("Leaving mod().");
    return require(path.join(root, 'report', name));
  };
  const Catalog = mod('catalog');
  const Limits = mod('limits');
  const Query = mod('query');
  const Rows = mod('rows');
  const Formats = mod('formats');
  const limits = Limits.fixed({});
  const extra = { id: 'unbounded', bounded: false, retention: '',
    paging: 'limit', relationships: [],
    fields: [{ id: 'a', type: 'string', meaning: '', filter: true,
               sort: true, group: true }] };
  const catalog = new Catalog(new Catalog().list().concat([extra]));
  const query = new Query({ catalog: catalog, limits: limits });
  const types = { count: 'number' };
  catalog.source('users').fields.forEach(function (field) {
    types[field.id] = field.type;
  });
  const offered = people(240);
  const kept = reads().map(function (document) {
    const read = query.validate(document, null);
    const rows = new Rows(read.plan, types);
    const asked = [];
    offered.forEach(function (row) {
      asked.push(rows.take(row));
    });
    const last = asked.indexOf(false);
    if (read.plan.aggregate) {
      rows.takeCounted({ status: 'locked', username: 'ann' }, 1000);
    }
    return { document: document, stoppedAt: last, rows: rows.finish() };
  });
  const meta = { realm: 'Ämne (one)', when: '2026-12-23T00:00:00.000Z' };
  const written = [];
  const write = function (document, rows, most) {
    log.debug("Entering write().");
    const plan = query.validate(document, null).plan;
    const pdf = Formats.pdf(plan, rows, meta, most);
    written.push({ document: document, rows: rows, most: most, meta: meta,
      json: Formats.json(plan, rows).toString('base64'),
      csv: Formats.csv(plan, rows).toString('base64'),
      pdf: pdf.ok ? pdf.body.toString('base64') : null });
    log.debug("Leaving write().");
  };
  const some = { source: 'users', select: ['username', 'factors',
    'createdAt', 'hasPassword', 'memberOf', 'mail'] };
  [undefined, 'en', 'es', 'fr-CA', 'de', 'fil', 'sv', 'zh-Hans', 'EN',
   'pt-BR'].forEach(function (locale) {
    write(Object.assign({}, some, locale ? { locale: locale } : {}),
          offered.slice(0, 12), 100);
  });
  write(some, offered, 100);
  write(some, offered, 2);
  write(some, [], 100);
  write(some, [], 0);
  write({ source: 'users', select: ['username'] }, offered.slice(0, 90), 100);
  // Twelve narrow columns: a header of several lines, and rows taller than
  // a page.
  const all = catalog.source('users').fields.map(function (field) {
    return field.id;
  });
  write({ source: 'users', select: all }, offered.slice(0, 50), 100);
  const long = { username: 'w '.repeat(200), mail: 'm'.repeat(255) };
  const narrow = catalog.source('passkeyCeremonies').fields.map(
    function (field) {
      return field.id;
    });
  write({ source: 'passkeyCeremonies', select: narrow }, [
    { client: long.username, actor: long.mail }, { client: 'x' }], 100);
  write({ source: 'users', aggregate: 'count' }, [{ count: 12 }], 1);
  const out = {
    stamps: STAMPS.map(function (one) {
      const at = Date.parse(one);
      return [one, Number.isFinite(at) ? at : null];
    }),
    extra: extra,
    documents: documents().map(function (one) {
      const answer = query.validate(one[0], one[1]);
      return { document: one[0] === undefined ? null : one[0],
               parameters: one[1] === undefined ? null : one[1],
               answer: answer.ok ? { plan: answer.plan }
                 : { code: answer.code, error: answer.error,
                     description: answer.description } };
    }),
    offered: offered,
    kept: kept,
    written: written,
    rights: rightsOf(root),
    sources: await require('./report-source-vectors.js').build(root),
    phrases: ['users', 'credentialHolders', 'groups', 'nothing'].map(
      function (id) {
        return [id, catalog.indexedPhrases(id), catalog.adminOnly(id)];
      })
  };
  log.debug("Leaving build().");
  return out;
}

module.exports = { build: build };
