// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: pdp-conditional-vectors.js
//
// ---------------------------------------------------------------------------
// NODE'S CONDITIONAL ACCESS (#444 phase 4), the third part of
// `pdp-vectors.js`, which has the format of the first.
//
//   * `documents`: what is written, and what is kept of it or every error;
//   * `compiled`: a document's policies, as XML;
//   * `facts`: an issuance question and what the gate knew, and the context
//     made of them;
//   * `requests`: a context, and the request made of it;
//   * `findings`: each document asked about each context;
//   * `merges`: two cells' copies of a row, and the one kept;
//   * `flows`: acts, decisions, signals and sweeps one after another over
//     the real service and its store, on a clock the flow sets.
//
// The people are ada, bob and eve; asking about `burning` fails, with
// `FAULT`.
//
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const FAULT = 'the register is on fire';
// A Tuesday.
const NOW = Date.UTC(2026, 2, 10, 15, 30, 0);
const MINUTE = 60 * 1000;
const PEOPLE = { ada: '11111111-1111-4111-8111-111111111111',
                 bob: '22222222-2222-4222-8222-222222222222',
                 eve: '33333333-3333-4333-8333-333333333333' };
const GROUPS = { ada: ['staff', 'leads'], bob: ['staff'], eve: [] };
const ROLES = { ada: ['VIP', 'EVERYBODY'], bob: ['EVERYBODY'],
                eve: ['EVERYBODY'], batch: ['STAFF'] };

function copy(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

// ---- Documents -------------------------------------------------------------

function doc(id, conditions, more) {
  return Object.assign({ id: id, name: 'The ' + id,
                         conditions: conditions }, more || {});
}

function windowOf(change) {
  return { type: 'time.window', window: Object.assign({
    zone: 'UTC', start: '09:00', end: '17:00' }, change) };
}

// Documents that are accepted: a condition of each type, each way of not
// knowing, each action, and every shape around them.
function accepted() {
  const out = [];
  const add = function (id, conditions, more) {
    out.push(doc(id, conditions, more));
  };
  const one = {
    'risk.score': ['gte', 0.7], 'risk.level': ['in', 'high'],
    'risk.user': ['eq', 'medium'], 'risk.indicator': ['in', 'new-country'],
    'risk.indicator.critical': ['in', 'leaked-password'],
    freshness: ['gt', 600], 'session.age': ['>=', 3600],
    interactive: ['eq', false], 'mfa.performed': ['=', 'false'],
    'mfa.origin': ['eq', 'upstream'], 'device.registered': ['eq', false],
    'device.compliant': ['==', false], 'device.platform': ['in', 'ios'],
    'federation.federated': ['eq', true], 'federation.idp': ['in', 'partner'],
    'delegation.delegated': ['eq', true], 'delegation.actor': ['in', 'bob'],
    'application.id': ['in', 'shop'],
    'application.classification': ['eq', 'secret'],
    'application.sensitivity': ['in', 'high'],
    'resource.id': ['eq', 'orders'], audience: ['in', 'api'],
    scope: ['in', 'write'], operation: ['eq', 'issue-access-token'],
    protocol: ['in', 'OAuth 2.0'], flow: ['eq', 'refresh_token'],
    amr: ['in', 'pwd'], acr: ['eq', 'phr'],
    'network.country': ['in', 'NO'],
    'network.cidr': ['in', 'office=10.0.0.0/8'],
    'identity.group': ['in', 'staff'], 'identity.role': ['eq', 'VIP'],
    'identity.kind': ['eq', 'user'],
    'identity.attribute': ['in', 'department=sales'],
    'signal.type': ['in', 'session-revoked']
  };
  Object.keys(one).forEach(function (type) {
    const id = type.replace(/\./g, '-');
    const condition = { type: type, op: one[type][0], values: [one[type][1]] };
    add(id, [condition]);
    add('not-' + id, [Object.assign({ negate: true }, condition)]);
  });
  ['unknown', 'not-applicable', 'match', 'no-match', 'permit'].forEach(
    function (missing) {
      ['risk.level', 'device.compliant', 'signal.type'].forEach(
        function (type) {
          [false, true].forEach(function (negate) {
            add('missing-' + missing + '-' + type.replace('.', '-') +
                (negate ? '-not' : ''),
                [{ type: type, op: one[type][0], values: [one[type][1]],
                   onMissing: missing, negate: negate }]);
          });
        });
    });
  ['deny', 'continue', 'permit'].forEach(function (unknown) {
    add('unknown-' + unknown, [{ type: 'risk.level', op: 'eq',
                                 values: ['high'] }],
        { onIndeterminate: unknown });
  });
  // How conditions and assignments are put together.
  const risky = { type: 'risk.level', op: 'eq', values: ['high'] };
  const away = { type: 'network.country', op: 'in', values: ['SE', 'NO'],
                 negate: true };
  const quiet = { type: 'device.platform', op: 'eq', values: ['ios'],
                  onMissing: 'not-applicable' };
  add('all-of', [risky, away, quiet]);
  add('any-of', [risky, away, quiet], { combine: 'or' });
  add('only-quiet', [quiet]);
  add('only-quiet-staff', [quiet], { assignments: { groups: ['staff'] } });
  add('nothing', []);
  add('everybody-but', [], { exclusions: { subjects: ['ada'],
                                           groups: ['leads'] } });
  add('assigned', [risky], { assignments: {
    subjects: ['ada', 'bob', 'ada'], groups: ['staff'], roles: ['VIP'],
    applications: ['shop'], resources: ['orders'] } });
  // Times.
  add('hours', [windowOf({})]);
  add('hours-allow', [windowOf({ polarity: 'allow' })]);
  add('hours-oslo', [windowOf({ zone: 'Europe/Oslo', start: 990,
                                end: '17:00' })]);
  add('hours-night', [windowOf({ start: '22:00', end: '06:00' })]);
  add('hours-tuesday', [windowOf({ days: [2, 3, 2] })]);
  add('hours-sunday', [windowOf({ days: [0] })]);
  add('hours-holiday', [windowOf({ holidays: ['2026-03-10'],
                                   start: '01:00', end: '02:00' })]);
  add('hours-no-holiday', [windowOf({ holidays: ['2026-03-10'],
                                      onHoliday: 'skip' })]);
  add('hours-later', [windowOf({ notBefore: '2026-03-11' })]);
  add('hours-over', [windowOf({ notAfter: '2026-03-10',
                                zone: 'Asia/Tokyo' })]);
  add('hours-many', [windowOf({}), windowOf({ zone: 'America/New_York' }),
                     windowOf({ zone: '+05:30', start: '20:00',
                                end: '22:00' })], { combine: 'any' });
  add('dated', [], { notBefore: '2026-03-10', notAfter: '2026-03-10' });
  add('not-yet', [], { notBefore: '2026-03-11' });
  add('past', [], { notAfter: '2026-03-09' });
  // Values as they may be written.
  add('critical-any', [{ type: 'risk.indicator.critical' }]);
  add('networks', [{ type: 'network.cidr', op: 'in', values: [
    { name: 'office', cidr: '10.1.0.0/16' }, 'home=192.0.2.7',
    'office=203.0.113.0/24'] }]);
  add('attributes', [{ type: 'identity.attribute', op: 'eq', values: [
    { name: 'department', value: 'sales' }, 'site=a=b'] }]);
  add('many-levels', [{ type: 'risk.level', op: 'in',
                        values: ['medium', 'high'] }]);
  add('a-score', [{ type: 'risk.score', op: '<', values: '0.5' }]);
  add('two-scores', [{ type: 'risk.score', op: 'eq', values: [0.9, 0.2] }]);
  // What a match does.
  const actions = {
    deny: [{ type: 'deny' }], revoke: [{ type: 'revoke-session' }],
    'step-mfa': [{ type: 'step-up' }],
    'step-phr': [{ type: 'step-up', factor: 'phr' }],
    'step-acr': [{ type: 'step-up', factor: 'acr', acr: 'gold' }],
    'step-and-deny': [{ type: 'step-up' }, { type: 'deny' }],
    'short-session': [{ type: 'restrict-session', maxAgeSeconds: 1800 }],
    'two-caps': [{ type: 'restrict-session', maxAgeSeconds: 7200 },
                 { type: 'restrict-session', maxAgeSeconds: '900' }],
    'short-token': [{ type: 'restrict-token', maxLifetimeSeconds: 120 }],
    'few-scopes': [{ type: 'restrict-token', scopes: ['read', 'write'] },
                   { type: 'restrict-token', scopes: ['read', ' '],
                     maxLifetimeSeconds: 600 }],
    'no-scopes': [{ type: 'restrict-token', scopes: [] }],
    none: []
  };
  Object.keys(actions).forEach(function (name) {
    ['deny', 'permit'].forEach(function (effect) {
      add('do-' + name + '-' + effect, [risky],
          { effect: effect, actions: actions[name] });
    });
  });
  ['report-only', 'audit-only'].forEach(function (mode) {
    add(mode, [risky], { mode: mode });
    add(mode + '-permit', [risky], { mode: mode, effect: 'permit' });
    add(mode + '-step', [risky], { mode: mode,
                                   actions: [{ type: 'step-up' }] });
    add(mode + '-continue', [risky], { mode: mode,
                                       onIndeterminate: 'continue' });
  });
  add('off', [], { enabled: false });
  return out;
}

// What is refused, most of it for several reasons at once.
function refusedDocuments() {
  const fine = { id: 'fine', name: 'Fine' };
  const of = function (change) {
    return Object.assign({}, fine, change);
  };
  const condition = function (one) {
    return of({ conditions: [one] });
  };
  const action = function (one) {
    return of({ actions: [one] });
  };
  const many = function (n, one) {
    return Array.from({ length: n }, function () { return one; });
  };
  const scored = { type: 'risk.score', op: 'gt', values: [1] };
  return [
    null, 'a policy', [], {}, 7, of({ id: 'Upper' }), of({ id: '-x' }),
    of({ id: ' fine ' }), of({ id: 'a'.repeat(64) }),
    of({ id: 'a'.repeat(65) }), of({ id: 12 }), of({ name: 'n'.repeat(201) }),
    of({ name: '  ' }), of({ mode: 'off', effect: 'allow', combine: 'xor',
                             onIndeterminate: 'maybe' }),
    of({ mode: ' ENFORCE ', combine: ' AND ', effect: '' }),
    of({ priority: 1.5 }), of({ priority: 'high' }), of({ priority: '7' }),
    of({ priority: '' }), of({ priority: -3 }), of({ priority: 1e21 }),
    of({ notBefore: 'today', notAfter: '2026-3-1' }),
    of({ notBefore: ' 2026-03-01 ', notAfter: null }),
    of({ zone: 'Mars/Base' }), of({ zone: 'europe/oslo' }),
    of({ zone: '+25:00' }), of({ zone: '-03:30' }), of({ zone: null }),
    of({ enabled: 'yes' }), of({ enabled: null }),
    of({ conditions: 'none' }), of({ conditions: [null, 'x', {}] }),
    of({ conditions: many(65, scored) }), of({ actions: many(33, {
      type: 'deny' }) }), of({ actions: {} }), of({ actions: ['deny'] }),
    condition({ type: 'weather' }), condition({ type: 'risk.score' }),
    condition({ type: 'risk.score', op: 'in', values: [1] }),
    condition({ type: 'risk.score', op: 'gt', values: ['much', '', null] }),
    condition({ type: 'freshness', op: 'gt', values: [-1, 1.5, '60'] }),
    condition({ type: 'interactive', op: 'eq', values: ['yes', 1, 'true'] }),
    condition({ type: 'risk.level', op: 'eq', values: [] }),
    condition({ type: 'risk.level', op: 'eq', values: ['', 'v'.repeat(201)] }),
    condition({ type: 'risk.level', op: 'EQ', values: many(65, 'high'),
                negate: 'no', onMissing: 'guess' }),
    condition({ type: 'risk.level', op: 'eq', values: null }),
    condition({ type: 'risk.indicator.critical', op: 'gt' }),
    condition({ type: 'risk.indicator.critical', op: 'in', values: [] }),
    condition({ type: 'network.cidr', op: 'in', values: [
      'office', '=10.0.0.0/8', 'a=10.0.0/8', 'a=10.0.0.0/33',
      'a=10.0.0.0/x', 'a=10.0.0.0/8x', 'a=300.0.0.1', 'a=::1/64',
      { name: 'b' }, { cidr: '10.0.0.0/8' }, 'a=10.0.0.0/-1'] }),
    condition({ type: 'identity.attribute', op: 'in', values: [
      'department', '=sales', {}, 'a='] }),
    condition({ type: 'time.window' }),
    condition({ type: 'time.window', window: [] }),
    condition({ type: 'time.window', values: [{ zone: 'UTC', start: 0,
                                                end: 1439 }] }),
    condition(windowOf({ zone: '', start: '24:00', end: '9:5' })),
    condition(windowOf({ start: 1440, end: 1.5 })),
    condition(windowOf({ start: '9:00', days: [7, 'x', '1', 1] })),
    condition(windowOf({ days: 'all', holidays: 'none' })),
    condition(windowOf({ holidays: ['soon', '2026-05-17', '2026-05-17'],
                         onHoliday: 'rest', polarity: 'both' })),
    condition(windowOf({ notBefore: 'now', notAfter: 'then' })),
    action({}), action({ type: 'step-up', factor: 'luck' }),
    action({ type: 'step-up', factor: null, acr: 5 }),
    action({ type: 'restrict-session' }),
    action({ type: 'restrict-session', maxAgeSeconds: 0 }),
    action({ type: 'restrict-session', maxAgeSeconds: '60' }),
    action({ type: 'restrict-token' }),
    action({ type: 'restrict-token', maxLifetimeSeconds: -1 }),
    action({ type: 'restrict-token', maxLifetimeSeconds: -1, scopes: 'a' }),
    action({ type: 'restrict-token', scopes: ['a', 'a', ''] }),
    of({ assignments: [] }), of({ assignments: { subjects: 'ada' } }),
    of({ assignments: { subjects: ['ada', '', null], planets: ['mars'] } }),
    of({ exclusions: { subjects: ['ada'], roles: ['VIP'] } }),
    of({ password: 'x', nested: [{ Token: 1, trusted: true }],
         trusted: false }),
    of({ trusted: true, Secret: null, extra: 'dropped' })
  ];
}

// ---- Contexts --------------------------------------------------------------

function contexts() {
  const person = { kind: 'user', name: 'ada', uuid: PEOPLE.ada,
                   groups: GROUPS.ada, roles: ROLES.ada };
  const out = {
    risky: { risk: { score: 0.9, level: 'high', user: 'high',
                     indicators: ['new-country', { id: 'leaked-password',
                                                   severity: 'CRITICAL' }],
                     signals: ['impossible-travel'], ip: '10.1.2.3',
                     country: 'SE' },
             device: { registered: true, compliant: false,
                       platform: 'ios' } },
    calm: { risk: { score: 0.2, level: 'low', user: 'medium' },
            network: { address: '192.0.2.7', country: 'NO' },
            authentication: { amr: ['pwd', 'otp'], acr: 'phr',
                              freshnessSeconds: 30 },
            mfa: { origin: 'Upstream' }, device: null,
            session: { ageSeconds: 7200 },
            federation: { federated: true, idp: 'partner' },
            delegation: { delegated: true, actor: 'bob' },
            signal: { type: ['session-revoked', ' '] } },
    known: { risk: { score: 0.5, level: 'medium', critical: ['x'] },
             freshness: 700.9, acr: 'silver', country: 'DE', ip: '10.0.0.1',
             authentication: { amr: ['pwd'], acr: 'gold' },
             mfa: { performed: false }, browser: false,
             device: { registered: true, compliant: true, platform: '' },
             session: { started: '2026-03-10T14:30:00Z' },
             federation: { federated: false },
             delegation: { delegated: false },
             signal: { type: 'session-revoked' }, protocol: 'SAML',
             flow: 'refresh_token', interactive: false,
             audience: ['api', 'api'], scopes: ['read', 'write'],
             resource: { id: 'orders' }, operation: 'issue-access-token',
             application: { clientId: 'shop', classification: 'secret',
                            sensitivity: 'high' } },
    blank: { subject: null },
    odd: { risk: 'high', device: { registered: 'yes' }, mfa: { origin: 'x',
           performed: true }, session: { ageSeconds: -5 },
           network: { address: '::1' }, scopes: 'read write read',
           audience: 7, application: 'back', kind: 'issue-access-token',
           delegation: { delegated: true }, federation: { federated: true },
           subject: Object.assign({}, person, {
             name: ' ada ', groups: 'staff other', roles: null,
             attributes: [{ name: 'department', value: 'sales' }, 'x', 'a=b']
           }) },
    program: { subject: { kind: 'application', name: 'batch',
                          roles: ['STAFF'], groups: [] },
               kind: 'issue-access-token', application: 'batch' },
    night: { now: '2026-03-10T23:15:00Z' },
    sunday: { now: Date.UTC(2026, 2, 8, 10, 0, 0) },
    summer: { now: '2026-07-01' },
    'step-able': { caStepUp: true, risk: { level: 'high' } },
    'step-no-browser': { caStepUp: true, browser: false,
                         risk: { level: 'high' } },
    'step-token': { caStepUp: true, kind: 'issue-access-token',
                    risk: { level: 'high' } },
    supposed: { hypothetical: true, canStepUp: true,
                risk: { level: 'high' } }
  };
  Object.keys(out).forEach(function (name) {
    out[name] = Object.assign({
      kind: 'start-session', now: new Date(NOW).toISOString(),
      subject: person, application: 'shop' }, out[name]);
  });
  return out;
}

function questions() {
  const at = Math.floor(NOW / 1000);
  const event = function (more) {
    return Object.assign({ at: at - 90, amr: ['pwd', 'otp'], acr: 'gold',
                           context: { address: '::ffff:10.1.2.3',
                                      country: 'SE' } }, more);
  };
  const partner = event({ authority: { kind: 'federation', id: 'partner' } });
  const ada = { kind: 'user', name: 'ada', authenticated: true };
  const code = 'issue-authorization-code';
  const session = { id: 's-1', authTime: at - 500, amr: ['pwd'], acr: '1',
                    events: [event({ at: at - 400 }), event({})],
                    risk: { country: 'FI' } };
  const risk = { level: 'HIGH', score: 0.8, signals: ['x'], country: 'DK' };
  return [
    [{}, {}],
    [{ kind: 'start-session', subject: ada, application: 'shop' }, {}],
    [{ kind: 'start-session', subject: ada, authenticationEvent: event({}),
       caStepUp: true }, { risk: risk, device: null }],
    [{ kind: 'start-session', subject: ada, authenticationEvent: partner },
     { risk: { level: '' } }],
    [{ kind: code, subject: ada, session: session, scope: ' read  write ' },
     { risk: risk, device: { platform: 'ios', compliance: 'compliant' } }],
    [{ kind: 'issue-access-token', subject: ada, session: session,
       scopes: ['read'], grantType: 'refresh_token', browser: false },
     { device: { compliance: 'non-compliant' } }],
    [{ kind: 'issue-access-token', subject: ada, protocol: 'OAuth' },
     { risk: null, device: { platform: 'mac', compliance: '' } }],
    [{ kind: 'issue-saml-assertion', subject: { name: 'bob' },
       session: { sid: 's-2', authTime: at + 60 } }, {}],
    [{ kind: 'issue-access-token', application: 'batch',
       subject: { kind: 'application', name: 'batch' } }, {}],
    [{ kind: 'issue-access-token', application: 'batch',
       subject: { kind: 'application', name: 'batch' }, actor: 'bob' },
     { risk: risk }],
    [{ kind: 'issue-access-token', actor: { sub: 'bob' },
       subject: { kind: 'user', name: 'ada', crossRealm: true,
                  sids: ['S-1-5'] } }, {}],
    [{ kind: 'issue-access-token', actor: { name: '' },
       subject: { kind: 'user', name: 'nobody', authenticated: false } }, {}],
    [{ kind: code, subject: ada, authentication: { amr: ['hwk'], acr: 'x' },
       session: { id: 's-3', events: [] } }, {}],
    [{ kind: code, subject: ada, session: {
      id: 's-4', events: [event({ authority: { kind: 'local' } })] } }, {}]
  ];
}

// ---- Flows -----------------------------------------------------------------

function flows() {
  const ada = { kind: 'user', name: 'ada' };
  const bob = { kind: 'user', name: 'bob' };
  const high = { type: 'risk.level', op: 'eq', values: ['high'] };
  const isAda = { type: 'identity.kind', op: 'eq', values: ['user'] };
  const revoked = { type: 'signal.type', op: 'in',
                    values: ['session-revoked'] };
  const cap = function (seconds, more) {
    return doc('cap', [isAda], Object.assign({ effect: 'permit', actions: [
      { type: 'restrict-session', maxAgeSeconds: seconds }] }, more));
  };
  const save = function (policy) {
    return { act: 'save', body: { policy: policy } };
  };
  const remove = function (id) {
    return { act: 'remove', body: { id: id } };
  };
  const decide = function (more, prior) {
    return { decide: Object.assign({
      kind: 'start-session', subject: ada, application: 'shop',
      risk: { level: 'low' }, sessionId: 's-1' }, more), prior: prior };
  };
  const aged = function (seconds, more) {
    return decide(Object.assign({ session: { ageSeconds: seconds } }, more));
  };
  const history = { act: 'history', body: {} };
  const signal = function (name, type) {
    return { signal: [name, type] };
  };
  const out = {
    acts: [
      { act: 'view' }, history, { act: 'export' }, { act: 'dance' },
      { act: '' }, { act: 'x'.repeat(80) }, save(null),
      save({ id: 'bad id' }), save(doc('one', [high])), remove('two'),
      save(doc('one', [high], { priority: 5 })), save(doc('two', [])),
      { act: 'export' }, { act: 'view' }, remove(' two '), remove('two'),
      remove(null), { act: 'simulate' },
      { act: 'simulate', body: { context: [] } },
      { act: 'simulate', body: { context: { token: 'x', trusted: true } } },
      { act: 'simulate', body: { context: {
        kind: 'start-session', subject: { kind: 'user', name: 'ada' },
        risk: { level: 'high' }, now: '2026-03-10T15:30:00Z' } } },
      { act: 'simulate', body: { context: { subject: {
        kind: 'user', name: 'burning' }, now: '2026-03-10' } } },
      { act: 'clear', body: { username: 'nobody' } }, { act: 'clear' },
      { act: 'clear', body: { username: ' ada ' } },
      { act: 'clear', body: { username: 'burning' } },
      signal('burning', 'x'), history
    ],
    imports: [
      save(doc('kept', [high])), { act: 'import' },
      { act: 'import', body: { version: 2, policies: [] } },
      { act: 'import', body: { version: '1', policies: {} } },
      { act: 'import', body: { policies: [doc('a', []), { id: 'B' }, 7] } },
      { act: 'import', body: { policies: [doc('a', []), doc('b', [high])] } },
      { act: 'import', body: { version: 1, replace: true, policies: [
        doc('b', []), doc('c', [high])] } },
      { act: 'import', body: { replace: true, policies: [
        doc('p1', []), doc('p2', []), doc('p3', []), doc('p4', []),
        doc('p5', [])] } },
      save(doc('d', [])), save(doc('e', [])), save(doc('f', [])),
      save(doc('e', [high])), { act: 'export' },
      { act: 'import', body: { replace: true, policies: [] } },
      { act: 'view' }
    ],
    decisions: [
      decide({}), save(doc('risky', [high])), decide({}),
      decide({ risk: { level: 'high' } }), decide({ risk: undefined }),
      decide({ risk: { level: 'high' }, preview: true }),
      decide({ risk: { level: 'high' }, subject: bob }, false),
      decide({ risk: { level: 'high' }, subject: { kind: 'user',
                                                   name: 'burning' } }),
      save(doc('watch', [high], { mode: 'report-only' })), remove('risky'),
      decide({ risk: { level: 'high' } }), history,
      { act: 'history', body: { limit: 2 } },
      { act: 'history', body: { limit: 'x' } },
      { act: 'history', body: { limit: -1 } }, { sweep: true }, history,
      { wait: 31 * 24 * 60 }, history, { sweep: true }
    ],
    asked: [
      save(doc('risky', [high])),
      { ask: { kind: 'start-session', subject: ada, application: 'shop' },
        known: { risk: { level: 'high' } } },
      { ask: { kind: 'start-session', subject: ada, application: 'shop' },
        known: { risk: { level: 'low' } } },
      { ask: { kind: 'start-session', subject: ada, application: 'shop' },
        known: {} },
      { ask: { kind: 'issue-access-token', application: 'batch',
               subject: { kind: 'application', name: 'batch' } },
        known: {} },
      { ask: { kind: 'start-session', subject: { name: 'burning' } },
        known: {} },
      history
    ],
    caps: [
      save(cap(1000)), aged(10), { cap: 'ada|user|app:shop' }, aged(1001),
      aged(1000), aged(5, { application: '' }),
      { cap: 'ada|user|sid:s-1' }, aged(5, { application: '',
                                             sessionId: '' }),
      // The cap outlives the match, but not the document.
      save(doc('other', [high])), aged(10), { cap: 'ada|user|app:shop' },
      save(cap(500)), { cap: 'ada|user|app:shop' }, aged(600), aged(10),
      { cap: 'ada|user|app:shop' }, save(cap(500, { effect: 'permit',
                                                    actions: [] })),
      { cap: 'ada|user|app:shop' }, aged(700), save(cap(400)), aged(10),
      decide({ session: { ageSeconds: 700 } }, false),
      { act: 'clear', body: { username: 'ada' } },
      { cap: 'ada|user|app:shop' }, aged(10), remove('cap'),
      { cap: 'ada|user|app:shop' }, aged(700), history
    ],
    'caps of another match': [
      save(doc('cap', [{ type: 'network.country', op: 'eq',
                         values: ['NO'] }],
               { effect: 'permit', onIndeterminate: 'continue', actions: [
                 { type: 'restrict-session', maxAgeSeconds: 300 }] })),
      aged(10, { country: 'NO' }), aged(200, { country: 'SE' }),
      aged(301, { country: 'SE' }), aged(301, {}), aged(301, {
        subject: bob }),
      save(doc('watch', [], { mode: 'report-only' })), aged(301, {}),
      { sweep: true }, aged(301, {}), { act: 'import', body: {
        replace: true, policies: [] } }, aged(301, {}), { sweep: true },
      { wait: 25 * 60 }, { sweep: true }
    ],
    signals: [
      save(doc('heard', [revoked])), decide({}),
      signal('ada', 'session-revoked'), signal('ada', ' '),
      signal('nobody', 'session-revoked'), signal('', 'x'), decide({}),
      decide({ subject: bob }), { wait: 59 }, decide({}), { wait: 2 },
      decide({}), signal('ada', 'session-revoked'),
      { act: 'clear', body: { username: 'ada' } },
      { act: 'clear', body: { username: 'ada' } }, decide({}),
      { received: { realm: 'default', username: 'ada',
                    type: 'session-revoked' } },
      { received: { realm: 'default', username: 'nobody', type: 'x' } },
      { received: { realm: 'no-such-realm', username: 'ada', type: 'x' } },
      { received: null }, decide({}), { sweep: true }, { wait: 200 },
      { sweep: true }, { sweep: true }
    ],
    reevaluations: [
      { reevaluate: ['ada', 'r'] }, save(doc('risky', [high])),
      { reevaluate: ['ada', 'r'], risk: { level: 'high' } },
      { reevaluate: ['ada', ''], risk: { level: 'low' } },
      { reevaluate: ['ada', 'r'], risk: null },
      { reevaluate: ['ada', 'r'], risk: 'fails' },
      { reevaluate: ['nobody', 'r'], risk: { level: 'high' } },
      { reevaluate: ['', 'r'], risk: { level: 'high' } },
      { reevaluate: ['bob', 'r'], risk: { level: 'high' }, ends: false },
      { reevaluate: ['bob', 'r'], risk: { level: 'high' }, ends: 'fails' },
      { reevaluate: ['burning', 'r'], risk: { level: 'high' } },
      save(doc('risky', [Object.assign({ onMissing: 'match' }, high)])),
      { reevaluate: ['ada', 'r'], risk: null },
      save(doc('risky', [high, { type: 'device.registered', op: 'eq',
                                 values: [false], onMissing: 'match' }])),
      { reevaluate: ['ada', 'r'], risk: { level: 'high' } },
      save(doc('risky', [high, windowOf({})])),
      { reevaluate: ['ada', 'r'], risk: { level: 'high' } },
      save(doc('risky', [high], { actions: [{ type: 'step-up' }] })),
      { reevaluate: ['ada', 'r'], risk: { level: 'high' } },
      save(doc('risky', [high], { actions: [{ type: 'revoke-session' }] })),
      { reevaluate: ['ada', 'r'], risk: { level: 'high' } },
      save(doc('risky', [high], { mode: 'report-only' })),
      { reevaluate: ['ada', 'r'], risk: { level: 'high' } },
      save(doc('heard', [revoked])), signal('ada', 'session-revoked'),
      { reevaluate: ['ada', 'r'], risk: { level: 'low' } }
    ]
  };
  const rows = [];
  Object.keys(out).forEach(function (name) {
    ['product', 'development'].forEach(function (mode) {
      rows.push({ name: name, mode: mode, steps: out[name] });
    });
  });
  rows.push({ name: 'off', mode: 'product', off: true, steps: [
    save(doc('risky', [])), decide({}), { reevaluate: ['ada', 'r'] },
    signal('ada', 'x'), { ask: { subject: ada }, known: {} }] });
  return rows;
}

function runFlow(CA, held, flow) {
  const seen = [];
  held.now = NOW;
  held.mode = flow.mode;
  held.off = flow.off === true;
  held.seen = seen;
  CA.store.reset();
  const service = CA.service;
  const errors = CA.errorCodes;
  const answered = function (value) {
    const code = value && typeof value === 'object' && value.ok === false
      ? errors.codeOf(value) : undefined;
    const out = copy(value === undefined ? null : value);
    if (out && code) {
      out.marked = code;
    }
    if (out && out.why && typeof out.why === 'object' && value.why) {
      out.why = String(value.why);
    }
    return out;
  };
  const steps = flow.steps.map(function (step) {
    seen.length = 0;
    held.risk = step.risk;
    held.ends = step.ends === undefined ? true : step.ends;
    let result = null;
    // The store stamps with the time it is given and reads by the clock.
    const clock = Date.now;
    Date.now = function () { return held.now; };
    try {
      if (step.wait) {
        held.now += step.wait * MINUTE;
      } else if (step.act !== undefined) {
        result = service.act(step.act, copy(step.body), 'root');
      } else if (step.decide) {
        const context = Object.assign({ now: new Date(held.now) },
                                      copy(step.decide));
        result = service.decideContext(context,
          step.prior === undefined ? null : { allowed: step.prior });
      } else if (step.ask) {
        result = service.decide(copy(step.ask), null, copy(step.known));
      } else if (step.signal) {
        result = service.noteSignal(step.signal[0], step.signal[1]);
      } else if (step.received !== undefined) {
        result = service.receiveSignal(copy(step.received));
      } else if (step.reevaluate) {
        result = service.reevaluate(step.reevaluate[0], step.reevaluate[1]);
      } else if (step.sweep) {
        result = service.sweep();
      } else if (step.cap) {
        result = CA.store.restriction(step.cap.replace('ada', PEOPLE.ada));
      }
    } catch (e) {
      result = { threw: e.message };
    } finally {
      Date.now = clock;
    }
    return { step: copy(step), answer: answered(result), seen: copy(seen) };
  });
  return { name: flow.name, mode: flow.mode, off: flow.off === true,
           steps: steps };
}

function merges(store) {
  const at = NOW;
  const sig = function (types, epoch, gen, changedAt) {
    return { types: types, epoch: epoch, gen: gen, changedAt: changedAt };
  };
  const many = {};
  for (let i = 0; i < 40; i++) {
    many['t' + i] = { at: at + (i % 7), epoch: 1 };
  }
  const signals = [
    undefined, null, {}, { types: { a: at }, clearedAt: at - 1 },
    { types: { a: at, b: at - 5 }, clearedAt: at - 1 }, { types: [] },
    sig({ a: { at: at, epoch: 0 } }, 0, 1, at),
    sig({ a: { at: at + 9, epoch: 0 }, b: { at: 1, epoch: 0 } }, 0, 3, at),
    sig({}, 1, 2, at + 4), sig({ c: { at: at, epoch: 1 } }, 1, 9, at + 5),
    sig(many, 1, 4, at)
  ];
  const caps = [
    undefined, null, {}, { gen: 1, maxAgeSeconds: 10, at: at },
    { gen: 1, maxAgeSeconds: 20, at: at }, { gen: 1, cleared: true, at: at },
    { gen: 2, maxAgeSeconds: 5, at: at }, { gen: 2, cleared: true, at: 1 }
  ];
  const pairs = function (all, merge) {
    const out = [];
    all.forEach(function (a) {
      all.forEach(function (b) {
        out.push({ mine: a === undefined ? null : a,
                   theirs: b === undefined ? null : b,
                   merged: copy(merge(a, b)) });
      });
    });
    return out;
  };
  return { signals: pairs(signals, store.mergeSignals),
           restrictions: pairs(caps, store.mergeRestrictions) };
}

// ---- The run ---------------------------------------------------------------

// Stands in for what conditional access asks: who somebody is, their groups
// and roles, their standing, and the ending of their sessions.
function install(at, held) {
  const helpers = at('common', 'helpers');
  const roles = at('common', 'roles');
  const known = function (name) {
    if (name === 'burning') {
      throw new Error(FAULT);
    }
    return Object.prototype.hasOwnProperty.call(PEOPLE, name);
  };
  helpers.hasSubjectResolver = function () { return true; };
  helpers.subjectForName = function (name) {
    return known(name) ? 'urn:uuid:' + PEOPLE[name] : name;
  };
  roles.groupsOf = function (name) { return GROUPS[name] || []; };
  roles.rolesOf = function (subject) { return ROLES[subject.name] || []; };
  at('risk', 'risk_engine').factsForIssuance = function () {
    if (held.risk === 'fails') {
      throw new Error(FAULT);
    }
    return held.risk || null;
  };
  const Service = at('conditional-access', 'ca_service').CaService;
  const settings = { 'conditionalAccess.maxPolicies': 4,
                     'conditionalAccess.signalTtlMinutes': 60 };
  return new Service(Object.assign({}, Service.defaultDeps(), {
    config: { value: function (key) {
      return key === 'conditionalAccess.enabled' ? !held.off : settings[key];
    } },
    mode: { failsOpenOnPolicyFault: function () {
      return held.mode === 'development';
    } },
    audit: { audit: function (row) { held.seen.push({ audit: row }); } },
    accountState: { endEverything: function (name) {
      held.seen.push({ ended: name });
      if (held.ends === 'fails') {
        throw new Error(FAULT);
      }
      return { ended: held.ends };
    } },
    now: function () { return held.now; }
  }));
}

function build(ROOT, requestOf) {
  const at = function () {
    return require(path.join.apply(path, [ROOT].concat(
      Array.prototype.slice.call(arguments))));
  };
  const held = { now: NOW, seen: [], mode: 'product' };
  const service = install(at, held);
  const of = function (name) { return at('conditional-access', name); };
  const Doc = of('ca_document');
  const Compile = of('ca_compile');
  const Context = of('ca_context');
  const Evaluate = of('ca_evaluate');
  const Facts = of('ca_facts');
  const store = of('ca_store');
  const xml = at('xacml', 'xacml_xml');

  const good = accepted();
  const documents = good.concat(refusedDocuments()).map(function (raw) {
    const checked = Doc.check(copy(raw));
    return { raw: raw, ok: checked.ok, errors: checked.errors || [],
             policy: checked.ok ? copy(checked.policy) : null };
  });
  const kept = documents.slice(0, good.length).map(function (row) {
    if (!row.ok) {
      throw new Error('refused: ' + row.raw.id + ' ' + row.errors);
    }
    return row.policy;
  });
  const compiled = kept.map(function (policy) {
    const made = Compile.prepare(policy);
    return {
      id: policy.id, policy: xml.writePolicy(made.policy),
      report: made.report ? xml.writePolicy(made.report) : null,
      atoms: made.atoms.map(function (atom) {
        return { type: atom.type, label: atom.label,
                 synthetic: atom.synthetic === true,
                 policy: xml.writePolicy(atom.policy) };
      })
    };
  });
  const given = contexts();
  const nobody = { types: [] };
  const requests = [];
  const findings = [];
  Object.keys(given).forEach(function (name) {
    [nobody, { types: ['session-revoked', ' other '] }, null].forEach(
      function (signals) {
        const made = Context.prepare(copy(given[name]), kept, signals);
        requests.push({ context: name, signals: signals,
                        request: requestOf(made.request) });
      });
    const ask = function (which, docs) {
      const made = Context.prepare(copy(given[name]), docs, nobody);
      const found = Evaluate.assess(made, docs);
      delete found.facts;
      findings.push({ context: name, which: which, finding: copy(found) });
    };
    kept.forEach(function (policy, i) { ask([i], [policy]); });
    // Several at once: every third, and all but those that refuse outright.
    for (let first = 0; first < 6; first++) {
      const which = kept.map(function (_policy, i) { return i; })
        .filter(function (i) { return i % 17 === first; });
      ask(which, which.map(function (i) { return kept[i]; }));
    }
  });
  const facts = questions().map(function (one) {
    return { asked: one[0], known: one[1],
             context: copy(Facts.build(copy(one[0]), copy(one[1]),
                                       new Date(NOW))) };
  });
  const errorCodes = at('common', 'error_codes');
  return {
    now: NOW, fault: FAULT, people: PEOPLE, groups: GROUPS, roles: ROLES,
    documents: documents, compiled: compiled, contexts: given,
    requests: requests, findings: findings, facts: facts,
    merges: merges(store),
    flows: flows().map(function (flow) {
      return runFlow({ store: store, service: service,
                       errorCodes: errorCodes }, held, flow);
    })
  };
}

module.exports = { build: build };
