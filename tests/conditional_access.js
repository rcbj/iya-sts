// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: conditional_access.js
//
// Conditional access (#1396), in process. One realm, removed at the end.
// The default realm is used only to show a policy does not cross it.

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'conditional_access',
  level: process.env.LOG_LEVEL || 'info' });

const config = require('../common/config');
const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const ca = require('../conditional-access/ca_service');
const CaStore = require('../conditional-access/ca_store');
const CaDocument = require('../conditional-access/ca_document');
const CaNetwork = require('../conditional-access/ca_network');
const CaTime = require('../conditional-access/ca_time');
const api = require('../mgmt-api/conditional_access_api');

const NIGHT = '2026-01-15T04:30:00Z';
const NOON = '2026-01-15T17:00:00Z';
const NEXT = '2026-01-16T04:00:00Z';
const REALM = 'ca' + Date.now().toString(36);

const REFUSAL = ['ok', 'errors', 'error', 'error_description', 'message',
                 'why', 'status'];

// One condition per type the rich context satisfies. time.window is its
// own section: it carries a window, not a value list.
const SWEEP = [
  ['risk-score', 'risk.score', 'gt', [5]],
  ['risk-level', 'risk.level', 'eq', ['low']],
  ['risk-user', 'risk.user', 'eq', ['ada']],
  ['risk-ind', 'risk.indicator', 'in', ['travel']],
  ['risk-crit', 'risk.indicator.critical', 'in', ['travel']],
  ['app-id', 'application.id', 'eq', ['wiki']],
  ['app-class', 'application.classification', 'eq', ['internal']],
  ['app-sens', 'application.sensitivity', 'eq', ['low']],
  ['resource', 'resource.id', 'eq', ['page']],
  ['audience', 'audience', 'in', ['api']],
  ['scope', 'scope', 'in', ['read']],
  ['operation', 'operation', 'eq', ['start-session']],
  ['protocol', 'protocol', 'eq', ['OpenID Connect']],
  ['flow', 'flow', 'eq', ['code']],
  ['interactive', 'interactive', 'eq', [true]],
  ['amr', 'amr', 'in', ['otp']],
  ['acr', 'acr', 'eq', ['urn:mfa']],
  ['mfa-done', 'mfa.performed', 'eq', [true]],
  ['mfa-from', 'mfa.origin', 'eq', ['local']],
  ['freshness', 'freshness', 'lt', [60]],
  ['network', 'network.cidr', 'in', ['lab=10.1.2.0/24']],
  ['country', 'network.country', 'eq', ['US']],
  ['dev-reg', 'device.registered', 'eq', [true]],
  ['dev-ok', 'device.compliant', 'eq', [true]],
  ['platform', 'device.platform', 'eq', ['linux']],
  ['group', 'identity.group', 'in', ['staff']],
  ['role', 'identity.role', 'in', ['reader']],
  ['attr', 'identity.attribute', 'in', ['dept=lab']],
  ['kind', 'identity.kind', 'eq', ['user']],
  ['age', 'session.age', 'gt', [10]],
  ['federated', 'federation.federated', 'eq', [true]],
  ['idp', 'federation.idp', 'eq', ['partner']],
  ['delegated', 'delegation.delegated', 'eq', [true]],
  ['actor', 'delegation.actor', 'eq', ['bob']],
  ['signal', 'signal.type', 'in', ['session-revoked']]
];

function errorsOf(result) {
  log.debug('Entering errorsOf().');
  const errors = result && result.errors;
  const text = Array.isArray(errors) ? errors.join(' ') : '';
  log.debug('Leaving errorsOf().');
  return text;
}

function on() {
  log.debug('Entering on().');
  const set = config.setOverride('conditionalAccess.enabled', true);
  log.debug('Leaving on().');
  return set;
}

function person(now) {
  log.debug('Entering person().');
  const asked = {
    kind: 'start-session',
    now: now || NIGHT,
    subject: {
      kind: 'user', name: 'ada', groups: ['staff'], roles: ['reader'],
      attributes: ['dept=lab']
    },
    application: {
      id: 'wiki', classification: 'internal', sensitivity: 'low'
    },
    resource: 'page',
    audience: ['api'],
    scopes: ['read'],
    protocol: 'OpenID Connect',
    flow: 'code',
    interactive: true,
    risk: {
      score: 10, level: 'low', user: 'ada',
      indicators: [{ id: 'travel', severity: 'critical' }]
    },
    ip: '10.1.2.3',
    country: 'US',
    authentication: { amr: ['otp'], acr: 'urn:mfa', freshnessSeconds: 30 },
    mfa: { performed: true, origin: 'local' },
    device: { registered: true, compliant: true, platform: 'linux' },
    federation: { federated: true, idp: 'partner' },
    delegation: { delegated: true, actor: 'bob' },
    session: { ageSeconds: 20 },
    signal: { type: 'session-revoked' }
  };
  log.debug('Leaving person().');
  return asked;
}

function aged(seconds) {
  log.debug('Entering aged().');
  const asked = person();
  asked.session = { ageSeconds: seconds };
  log.debug('Leaving aged().');
  return asked;
}

function deny(id, conditions, extra) {
  log.debug('Entering deny().');
  const doc = {
    id: id, name: id, conditions: conditions || [],
    actions: [{ type: 'deny' }]
  };
  if (extra) {
    Object.keys(extra).forEach(function (key) {
      doc[key] = extra[key];
    });
  }
  const saved = ca.save(doc, 'ada');
  log.debug('Leaving deny().');
  return saved;
}

function prior() {
  log.debug('Entering prior().');
  const answer = { allowed: true };
  log.debug('Leaving prior().');
  return answer;
}

function noCode(t, value, what) {
  log.debug('Entering noCode().');
  const text = JSON.stringify(value);
  t.check(text.indexOf('STS-') < 0, what, text);
  log.debug('Leaving noCode().');
}

function clocks(t) {
  log.debug('Entering clocks().');
  const night = CaTime.clock(new Date(NIGHT), 'America/New_York');
  t.equal(night.minutes, 1410, '23:30 in New York is 1410 minutes');
  t.equal(night.dow, 3, '2026-01-14 in New York is Wednesday');
  t.equal(night.date, '2026-01-14', 'the zone-local date is the 14th');
  const noon = CaTime.clock(new Date(NOON), 'America/New_York');
  t.equal(noon.minutes, 720, 'noon in New York is 720 minutes');
  t.equal(CaTime.clock(new Date(NIGHT), 'Not/A_Zone'), null,
          'an unknown zone is not the host zone');
  log.debug('Leaving clocks().');
}

function networks(t) {
  log.debug('Entering networks().');
  const any = CaNetwork.ipv4('8.8.8.8');
  const host = CaNetwork.ipv4('10.1.2.3');
  const next = CaNetwork.ipv4('10.1.2.4');
  t.equal(CaNetwork.contains('0.0.0.0/0', any), true,
          'prefix 0 matches every address');
  t.equal(CaNetwork.contains('10.1.2.3/32', host), true,
          'prefix 32 matches that address');
  t.equal(CaNetwork.contains('10.1.2.3/32', next), false,
          'prefix 32 does not match the next address');
  t.equal(CaNetwork.ipv4('10.1.2.256'), null, 'octet 256 is not an address');
  t.equal(CaNetwork.ipv4('nope'), null, 'a word is not an address');
  const named = CaNetwork.named('lab=10.0.0.0/8');
  t.equal(named.name, 'lab', 'a name=cidr value keeps the name');
  t.equal(named.cidr, '10.0.0.0/8', 'a name=cidr value keeps the prefix');
  const object = CaNetwork.named({ name: 'lab', cidr: '10.1.2.3/32' });
  t.equal(object.name, 'lab', 'an object value keeps the name');
  t.equal(CaNetwork.named('noprefix'), null, 'a value without = is not named');
  t.equal(CaNetwork.named('lab=10.0.0.0/99'), null, 'prefix 99 is refused');
  log.debug('Leaving networks().');
}

function featureOff(t) {
  log.debug('Entering featureOff().');
  config.clearOverride('conditionalAccess.enabled');
  const saved = deny('asleep', []);
  t.check(saved.ok, 'a policy can be saved while the feature is off',
          errorsOf(saved));
  let loaded = false;
  const real = CaStore.policies;
  CaStore.policies = function () {
    loaded = true;
    return real();
  };
  try {
    t.equal(ca.decide(person(), prior()), null,
            'off, decide does not attach a finding');
    t.equal(loaded, false, 'off, decide does not load policies');
  } finally {
    CaStore.policies = real;
  }
  const explained = ca.simulate(person(), 'ada');
  t.equal(explained.ok, true, 'simulation runs while the feature is off');
  t.equal(explained.hypothetical, true, 'a simulation is marked hypothetical');
  t.equal(explained.code, undefined, 'a simulation omits the error code');
  ca.reset();
  log.debug('Leaving featureOff().');
}

function sweep(t) {
  log.debug('Entering sweep().');
  const enabled = on();
  t.check(enabled.ok, 'the realm can turn conditional access on',
          errorsOf(enabled));
  SWEEP.forEach(function (row) {
    ca.reset();
    const saved = deny(row[0], [{
      type: row[1], op: row[2], values: row[3]
    }]);
    t.check(saved.ok, row[1] + ' saved', errorsOf(saved));
    const finding = ca.decide(person(), prior());
    t.check(finding && finding.code === 'STS-CA-0003',
            row[1] + ' denies', finding && finding.code);
    const cond = finding && finding.policies[0] &&
      finding.policies[0].conditions[0];
    t.equal(cond && cond.state, 'TRUE', row[1] + ' is TRUE');
    t.equal(finding.policies[0].pdpAgrees, true,
            row[1] + ' agrees with the PDP');
    noCode(t, finding.explanation, row[1] + ' explanation has no code');
  });
  ca.reset();
  const any = deny('any-crit', [{
    type: 'risk.indicator.critical', values: []
  }]);
  t.check(any.ok, 'an empty critical list saved', errorsOf(any));
  const critical = ca.decide(person(), prior());
  t.equal(critical && critical.code, 'STS-CA-0003',
          'any critical indicator denies');
  ca.reset();
  log.debug('Leaving sweep().');
}

function documents(t) {
  log.debug('Entering documents().');
  const secret = ca.save({
    id: 'secret', name: 'secret', password: 'x', actions: [{ type: 'deny' }]
  }, 'ada');
  t.equal(secret.ok, false, 'a password key is refused');
  t.equal(errorCodes.codeOf(secret), 'STS-CA-0001',
          'a refused save is STS-CA-0001');
  noCode(t, secret.errors, 'a save refusal has no code in the sentence');
  const trusted = ca.save({
    id: 'trusted', name: 'trusted', trusted: true,
    actions: [{ type: 'deny' }]
  }, 'ada');
  t.equal(trusted.ok, false, 'trusted: true is refused');
  const badId = ca.save({ id: 'Bad', name: 'Bad' }, 'ada');
  t.equal(badId.ok, false, 'an id must be a lowercase slug');
  const badType = ca.save({
    id: 'bad-type', name: 'bad-type',
    conditions: [{ type: 'nope', op: 'eq', values: ['a'] }]
  }, 'ada');
  t.equal(badType.ok, false, 'an unknown condition type is refused');
  const zone = ca.save({
    id: 'bad-zone', name: 'bad-zone',
    conditions: [{
      type: 'time.window',
      window: { zone: 'Not/A_Zone', start: '09:00', end: '17:00' }
    }]
  }, 'ada');
  t.equal(zone.ok, false, 'a window needs a real IANA zone');
  const gone = ca.remove('missing', 'ada');
  t.equal(gone.ok, false, 'an unknown id is refused');
  t.equal(errorCodes.codeOf(gone), 'STS-CA-0012',
          'an unknown id is STS-CA-0012');
  noCode(t, gone.errors, 'a remove refusal has no code in the sentence');
  log.debug('Leaving documents().');
}

function modes(t) {
  log.debug('Entering modes().');
  ca.reset();
  let saved = deny('report', [], { mode: 'report-only' });
  t.check(saved.ok, 'report-only saved', errorsOf(saved));
  let finding = ca.decide(person(), prior());
  t.equal(finding.allowed, true, 'report-only allows');
  t.equal(finding.enforced, false, 'report-only is not enforced');
  t.equal(finding.reportOnly, true, 'report-only is marked');
  t.equal(finding.action, 'report', 'report-only action is report');
  t.equal(finding.code, 'STS-CA-0006', 'report-only is STS-CA-0006');
  ca.reset();
  saved = deny('audit', [], { mode: 'audit-only' });
  t.check(saved.ok, 'audit-only saved', errorsOf(saved));
  finding = ca.decide(person(), prior());
  t.equal(finding.code, 'STS-CA-0016', 'audit-only is STS-CA-0016');
  t.equal(finding.action, 'report', 'audit-only action is report');
  t.equal(finding.auditOnly, true, 'audit-only is marked');
  t.equal(finding.allowed, true, 'audit-only allows');
  ca.reset();
  deny('report', [], { mode: 'report-only' });
  deny('enforce', []);
  finding = ca.decide(person(), prior());
  t.equal(finding.action, 'deny', 'an enforcing deny wins over report-only');
  t.equal(finding.code, 'STS-CA-0003', 'the enforcing deny keeps its code');
  t.equal(finding.reportOnly, true, 'the report-only row is still recorded');
  ca.reset();
  ca.save({
    id: 'allow', name: 'allow', effect: 'permit', actions: []
  }, 'ada');
  deny('report', [], { mode: 'report-only' });
  finding = ca.decide(person(), prior());
  t.equal(finding.action, 'permit', 'an enforcing permit stays a permit');
  t.equal(finding.allowed, true, 'the permit is allowed');
  t.equal(finding.reportOnly, true, 'the report-only deny is listed');
  ca.reset();
  saved = ca.save({
    id: 'low', name: 'low', priority: 10,
    actions: [{ type: 'revoke-session' }]
  }, 'ada');
  t.check(saved.ok, 'revoke saved', errorsOf(saved));
  deny('high', [], { priority: 50 });
  finding = ca.decide(person(), prior());
  t.equal(finding.action, 'revoke', 'the lower priority revoke wins');
  ca.reset();
  ca.save({
    id: 'low', name: 'low', priority: 10, actions: [{ type: 'deny' }]
  }, 'ada');
  ca.save({
    id: 'high', name: 'high', priority: 50,
    actions: [{ type: 'revoke-session' }]
  }, 'ada');
  finding = ca.decide(person(), prior());
  t.equal(finding.action, 'deny', 'swapped, the lower priority deny wins');
  ca.reset();
  saved = ca.save({
    id: 'step', name: 'step', actions: [{ type: 'step-up', factor: 'mfa' }]
  }, 'ada');
  t.check(saved.ok, 'step-up saved', errorsOf(saved));
  finding = ca.decide(person(), prior());
  t.equal(finding.action, 'step-up', 'a browser issuance can step up');
  t.equal(finding.code, 'STS-CA-0004', 'step-up is STS-CA-0004');
  t.equal(finding.factor, 'mfa', 'the factor is mfa');
  const quiet = person();
  quiet.browser = false;
  finding = ca.decide(quiet, prior());
  t.equal(finding.action, 'unsupported-step-up',
          'a non-browser issuance cannot step up');
  t.equal(finding.code, 'STS-CA-0005',
          'that refusal is STS-CA-0005');
  deny('hard', [], { priority: 1 });
  finding = ca.decide(person(), prior());
  t.equal(finding.action, 'deny', 'a hard deny beats a step-up');
  t.equal(finding.code, 'STS-CA-0003', 'the hard deny keeps STS-CA-0003');
  ca.reset();
  log.debug('Leaving modes().');
}

function folding(t) {
  log.debug('Entering folding().');
  ca.reset();
  let saved = deny('both', [
    { type: 'network.country', op: 'eq', values: ['US'] },
    { type: 'network.country', op: 'eq', values: ['ZZ'] }
  ], { combine: 'all' });
  t.check(saved.ok, 'all saved', errorsOf(saved));
  t.equal(ca.decide(person(), prior()), null, 'all is false when one is');
  ca.reset();
  saved = deny('either', [
    { type: 'network.country', op: 'eq', values: ['US'] },
    { type: 'network.country', op: 'eq', values: ['ZZ'] }
  ], { combine: 'any' });
  t.check(saved.ok, 'any saved', errorsOf(saved));
  let finding = ca.decide(person(), prior());
  t.equal(finding && finding.code, 'STS-CA-0003', 'any is true when one is');
  ca.reset();
  saved = deny('flipped', [{
    type: 'network.country', op: 'eq', values: ['US'], negate: true
  }]);
  t.check(saved.ok, 'negate saved', errorsOf(saved));
  t.equal(ca.decide(person(), prior()), null, 'negate flips a true country');
  ca.reset();
  deny('other', [{
    type: 'network.country', op: 'eq', values: ['ZZ'], negate: true
  }]);
  finding = ca.decide(person(), prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'negate of a false country matches');
  ca.reset();
  deny('wiki-only', [{
    type: 'application.id', op: 'eq', values: ['wiki']
  }]);
  const emptyApp = person();
  emptyApp.application = '';
  t.equal(ca.decide(emptyApp, prior()), null,
          'an empty application id is present and misses');
  ca.reset();
  deny('proto', [{
    type: 'protocol', op: 'eq', values: ['OpenID Connect']
  }]);
  const unknown = person();
  unknown.kind = 'not-a-kind';
  unknown.protocol = '';
  finding = ca.decide(unknown, prior());
  t.equal(finding && finding.code, 'STS-CA-0007',
          'an unknown protocol fails closed');
  t.equal(finding.policies[0].conditions[0].state, 'UNKNOWN',
          'the missing protocol is UNKNOWN');
  t.equal(finding.policies[0].pdpAgrees, null,
          'an unknown atom is not compared with the PDP');
  ca.reset();
  log.debug('Leaving folding().');
}

function missing(t) {
  log.debug('Entering missing().');
  ca.reset();
  const bare = person();
  delete bare.country;
  let saved = deny('match', [{
    type: 'network.country', op: 'eq', values: ['US'], onMissing: 'match'
  }]);
  t.check(saved.ok, 'onMissing match saved', errorsOf(saved));
  let finding = ca.decide(bare, prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'onMissing match is a deny');
  ca.reset();
  deny('closed', [{
    type: 'network.country', op: 'eq', values: ['US'], onMissing: 'unknown'
  }]);
  finding = ca.decide(bare, prior());
  t.equal(finding && finding.code, 'STS-CA-0007',
          'onMissing unknown fails closed');
  t.equal(finding.policies[0].pdpAgrees, null,
          'the fail-closed row is not a PDP agreement');
  ca.reset();
  deny('drop', [{
    type: 'network.country', op: 'eq', values: ['US'],
    onMissing: 'not-applicable'
  }]);
  t.equal(ca.decide(bare, prior()), null,
          'onMissing not-applicable with nothing else is a miss');
  ca.reset();
  deny('no', [{
    type: 'network.country', op: 'eq', values: ['US'], onMissing: 'no-match'
  }]);
  t.equal(ca.decide(bare, prior()), null, 'onMissing no-match is a miss');
  ca.reset();
  saved = deny('skip', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { onIndeterminate: 'continue' });
  t.check(saved.ok, 'continue saved', errorsOf(saved));
  t.equal(ca.decide(bare, prior()), null, 'continue skips an unknown policy');
  ca.reset();
  deny('pass', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { onIndeterminate: 'permit' });
  finding = ca.decide(bare, prior());
  t.equal(finding && finding.action, 'permit',
          'onIndeterminate permit does not deny');
  t.equal(finding.code, null, 'that permit carries no code');
  ca.reset();
  log.debug('Leaving missing().');
}

function windows(t) {
  log.debug('Entering windows().');
  ca.reset();
  const overnight = {
    zone: 'America/New_York', start: '22:00', end: '06:00', days: []
  };
  let saved = deny('night', [{ type: 'time.window', window: overnight }]);
  t.check(saved.ok, 'the overnight window saved', errorsOf(saved));
  let finding = ca.decide(person(NIGHT), prior());
  t.equal(finding && finding.code, 'STS-CA-0003', '23:30 New York matches');
  t.equal(ca.decide(person(NOON), prior()), null, 'noon New York does not');
  ca.reset();
  const office = {
    zone: 'America/New_York', start: '09:00', end: '17:00',
    holidays: ['2026-01-14'], onHoliday: 'match', days: []
  };
  saved = deny('holiday', [{ type: 'time.window', window: office }]);
  t.check(saved.ok, 'the holiday window saved', errorsOf(saved));
  finding = ca.decide(person(NIGHT), prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'outside hours, a holiday still matches');
  t.equal(ca.decide(person(NEXT), prior()), null,
          'the next night is neither the holiday nor the hours');
  ca.reset();
  const skipped = Object.assign({}, office, { onHoliday: 'skip' });
  deny('skip-day', [{ type: 'time.window', window: skipped }]);
  t.equal(ca.decide(person(NIGHT), prior()), null,
          'skip does not match the holiday outside hours');
  ca.reset();
  const early = {
    zone: 'America/New_York', start: '09:00', end: '17:00',
    notBefore: '2026-01-20', days: []
  };
  deny('early', [{ type: 'time.window', window: early }]);
  t.equal(ca.decide(person(NIGHT), prior()), null,
          'before the window date is a miss, not unknown');
  ca.reset();
  deny('later', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { notBefore: '2026-01-16' });
  t.equal(ca.decide(person(), prior()), null,
          'a policy not yet in force is skipped');
  ca.reset();
  deny('ended', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { notAfter: '2026-01-14' });
  t.equal(ca.decide(person(), prior()), null,
          'a policy past its date is skipped');
  ca.reset();
  deny('disabled', [], { enabled: false });
  t.equal(ca.decide(person(), prior()), null, 'a disabled policy is skipped');
  ca.reset();
  log.debug('Leaving windows().');
}

function faults(t) {
  log.debug('Entering faults().');
  ca.reset();
  const mode = require('../common/mode');
  const open = mode.failsOpenOnPolicyFault;
  const real = CaStore.policies;
  mode.failsOpenOnPolicyFault = function () {
    return false;
  };
  CaStore.policies = function () {
    throw new Error('store down');
  };
  try {
    const finding = ca.decide(person(), prior());
    t.equal(finding && finding.code, 'STS-CA-0002',
            'a throw is an enforced deny when the mode fails closed');
    t.equal(finding.allowed, false, 'the closed fault denies');
    noCode(t, finding.explanation, 'the fault explanation has no code');
  } finally {
    mode.failsOpenOnPolicyFault = open;
    CaStore.policies = real;
  }
  CaStore.policies = function () {
    throw new Error('store down');
  };
  try {
    t.equal(ca.decide(person(), prior()), null,
            'development leaves the role answer on the same throw');
  } finally {
    CaStore.policies = real;
  }
  const checked = CaDocument.check({
    id: 'score', name: 'score',
    conditions: [{ type: 'risk.score', op: 'gt', values: [5] }],
    actions: [{ type: 'deny' }]
  });
  t.check(checked.ok, 'a numeric score policy checks', errorsOf(checked));
  checked.policy.conditions[0].values[0] = 'nope';
  CaStore.save(checked.policy);
  const odd = ca.decide(person(), prior());
  t.equal(odd && odd.code, 'STS-CA-0011',
          'a non-numeric score is indeterminate, not missing');
  ca.reset();
  deny('sig', [{ type: 'signal.type', op: 'in', values: ['session-revoked'] }]);
  const signals = CaStore.signals;
  CaStore.signals = function () {
    return null;
  };
  try {
    const finding = ca.decide(person(), prior());
    t.equal(finding && finding.code, 'STS-CA-0014',
            'an unreadable signal store fails closed');
  } finally {
    CaStore.signals = signals;
  }
  ca.reset();
  ca.save({
    id: 'empty-sig', name: 'empty-sig', effect: 'permit',
    conditions: [{
      type: 'signal.type', op: 'in', values: ['session-revoked']
    }]
  }, 'ada');
  const quiet = person();
  delete quiet.signal;
  t.equal(ca.decide(quiet, prior()), null,
          'a known-empty signal list does not permit');
  ca.reset();
  log.debug('Leaving faults().');
}

function caps(t) {
  log.debug('Entering caps().');
  ca.reset();
  config.clearOverride('conditionalAccess.enabled');
  const lifetime = 100;
  const scopes = ['read', 'admin'];
  t.equal(ca.capLifetime(lifetime, 'ada'), lifetime,
          'off, the lifetime comes back itself');
  t.equal(ca.constrainScopes('ada', scopes), scopes,
          'off, the scope list comes back itself');
  t.equal(ca.tokenLifetimeCap('ada'), null, 'off, there is no stored cap');
  on();
  let saved = ca.save({
    id: 'wide', name: 'wide', effect: 'deny',
    actions: [{
      type: 'restrict-token', maxLifetimeSeconds: 100,
      scopes: ['read', 'write']
    }]
  }, 'ada');
  t.check(saved.ok, 'the wider token cap saved', errorsOf(saved));
  saved = ca.save({
    id: 'narrow', name: 'narrow', effect: 'deny',
    actions: [{
      type: 'restrict-token', maxLifetimeSeconds: 30,
      scopes: ['read', 'profile']
    }]
  }, 'ada');
  t.check(saved.ok, 'the narrower token cap saved', errorsOf(saved));
  let finding = ca.decide(person(), prior());
  t.equal(finding && finding.allowed, true, 'restrictions allow');
  t.equal(finding.restrictions.maxLifetimeSeconds, 30,
          'lifetimes take the minimum');
  t.equal(finding.restrictions.scopes.join(' '), 'read',
          'scopes take the intersection');
  t.equal(ca.capLifetime(100, 'ada'), 30, 'a larger lifetime is capped');
  t.equal(ca.capLifetime(10, 'ada'), 10, 'a smaller lifetime is kept');
  const issued = ca.constrainScopes('ada', ['read', 'admin']);
  t.equal(issued.join(' '), 'read', 'a list loses a scope that is not stored');
  t.check(issued !== scopes, 'the filtered list is a new array');
  t.equal(ca.constrainScopes('ada', 'read admin'), 'read',
          'a scope string is filtered the same way');
  ca.reset();
  saved = ca.save({
    id: 'session', name: 'session', effect: 'deny',
    actions: [{ type: 'restrict-session', maxAgeSeconds: 50 }]
  }, 'ada');
  t.check(saved.ok, 'the session cap saved', errorsOf(saved));
  finding = ca.decide(aged(10), prior());
  t.equal(finding && finding.allowed, true, 'a young session is allowed');
  t.equal(CaStore.restrictions('ada').maxAgeSeconds, 50,
          'the cap is stored');
  ca.remove('session', 'ada');
  t.equal(ca.decide(aged(50), prior()), null,
          'an age equal to the stored cap is allowed');
  finding = ca.decide(aged(80), prior());
  t.equal(finding && finding.code, 'STS-CA-0015',
          'a later miss still applies the stored cap');
  const unaged = person();
  delete unaged.session;
  t.equal(ca.decide(unaged, prior()), null,
          'an unknown age does not trip the stored cap');
  saved = ca.save({
    id: 'tighter', name: 'tighter', effect: 'deny',
    actions: [{ type: 'restrict-session', maxAgeSeconds: 5 }]
  }, 'ada');
  t.check(saved.ok, 'the tighter cap saved', errorsOf(saved));
  finding = ca.decide(aged(10), prior());
  t.equal(finding && finding.code, 'STS-CA-0015',
          'a new cap the session already exceeds denies');
  t.equal(CaStore.restrictions('ada').maxAgeSeconds, 50,
          'the previous cap is left in place');
  ca.remove('tighter', 'ada');
  t.equal(ca.decide(aged(40), prior()), null,
          'under the old cap is still allowed');
  t.equal(ca.decide(aged(80), { allowed: false }), null,
          'a role denial does not apply the stored cap');
  ca.reset();
  log.debug('Leaving caps().');
}

function simulation(t) {
  log.debug('Entering simulation().');
  ca.reset();
  deny('vacuous', []);
  const before = ca.history(10).history.length;
  const explained = ca.simulate({
    kind: 'start-session', country: 'US', now: NIGHT
  }, 'ada');
  t.equal(explained.ok, true, 'a context simulates');
  t.equal(explained.hypothetical, true, 'the answer is hypothetical');
  t.equal(explained.decision, 'deny', 'the hypothetical decision is a deny');
  t.check(explained.matched.indexOf('vacuous') >= 0, 'the match is named');
  t.equal(ca.history(10).history.length, before,
          'simulation writes no history');
  const secret = ca.simulate({ password: 'x' }, 'ada');
  t.equal(secret.ok, false, 'a secret in a context is refused');
  t.equal(errorCodes.codeOf(secret), 'STS-CA-0008',
          'that refusal is STS-CA-0008');
  noCode(t, secret.errors, 'a simulation refusal has no code');
  const trusted = ca.simulate({ trusted: true }, 'ada');
  t.equal(trusted.ok, false, 'a trusted context is refused');
  const word = ca.simulate({ note: 'token' }, 'ada');
  t.equal(word.ok, true, 'the word token in a value is not a secret');
  ca.reset();
  log.debug('Leaving simulation().');
}

function transfer(t) {
  log.debug('Entering transfer().');
  ca.reset();
  deny('kept', []);
  let imported = ca.importSet({
    version: 9, policies: [], replace: true
  }, 'ada');
  t.equal(imported.ok, false, 'an unknown version is refused');
  t.equal(errorCodes.codeOf(imported), 'STS-CA-0009',
          'that refusal is STS-CA-0009');
  t.equal(CaStore.policies().length, 1, 'the refusal does not clear');
  imported = ca.importSet({
    policies: [{ id: 'Bad', name: 'Bad' }], replace: true
  }, 'ada');
  t.equal(imported.ok, false, 'one bad document refuses the set');
  t.equal(CaStore.policies().length, 1, 'a bad set does not clear');
  noCode(t, imported.errors, 'an import refusal has no code');
  const doc = {
    id: 'brought', name: 'brought', actions: [{ type: 'deny' }]
  };
  imported = ca.importSet({ policies: [doc], replace: true }, 'ada');
  t.equal(imported.ok, true, 'a good set imports');
  t.equal(CaStore.policies().length, 1, 'replace dropped the previous policy');
  t.equal(CaStore.policies()[0].id, 'brought', 'the imported id is stored');
  const exported = ca.exportSet();
  t.equal(exported.version, 1, 'the export is version 1');
  t.equal(exported.policies[0].id, 'brought', 'the export carries the policy');
  ca.reset();
  log.debug('Leaving transfer().');
}

function historyOf(t) {
  log.debug('Entering historyOf().');
  ca.reset();
  deny('vacuous', []);
  const finding = ca.decide(person(), prior());
  t.check(finding && finding.code, 'the deny is recorded',
          finding && finding.code);
  noCode(t, finding.explanation, 'the explanation has no code');
  const rows = ca.history(10).history;
  t.equal(rows.length, 1, 'one decision is remembered');
  t.equal(rows[0].subject, 'ada', 'the row names the subject');
  t.equal(rows[0].decision, 'deny', 'the row names the decision');
  noCode(t, rows[0], 'a history row has no code');
  ca.remove('vacuous', 'ada');
  t.equal(ca.decide(person(), prior()), null, 'a miss decides nothing');
  t.equal(ca.history(10).history.length, 1, 'a miss writes no history');
  ca.reset();
  log.debug('Leaving historyOf().');
}

function signals(t) {
  log.debug('Entering signals().');
  ca.reset();
  ca.noteSignal('ada', 'session-revoked');
  deny('sig', [{
    type: 'signal.type', op: 'in', values: ['session-revoked']
  }]);
  const asked = person();
  delete asked.signal;
  const finding = ca.decide(asked, prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'a stored signal matches without one on the request');
  ca.reset();
  log.debug('Leaving signals().');
}

function reevaluate(t) {
  log.debug('Entering reevaluate().');
  const account = require('../common/account_state');
  const real = account.endEverything;
  const calls = [];
  account.endEverything = function (name, info) {
    calls.push({ name: name, info: info });
    return { ended: true };
  };
  try {
    ca.reset();
    config.clearOverride('conditionalAccess.enabled');
    deny('vacuous', []);
    t.equal(ca.reevaluate('ada', '').endedSessions, false,
            'off, reevaluation ends nothing');
    on();
    let ended = ca.reevaluate('ada', '');
    t.equal(ended.endedSessions, true, 'a vacuous deny ends the sessions');
    t.equal(calls[0].name, 'ada', 'the person is the one named');
    t.equal(calls[0].info.by, 'conditional access', 'the end names its cause');
    calls.length = 0;
    ca.reset();
    deny('report', [], { mode: 'report-only' });
    ended = ca.reevaluate('ada', '');
    t.equal(ended.endedSessions, false, 'report-only ends nothing');
    t.equal(calls.length, 0, 'report-only does not call the end');
    ca.reset();
    ca.save({
      id: 'staff', name: 'staff',
      assignments: { groups: ['staff'] },
      actions: [{ type: 'deny' }]
    }, 'ada');
    ended = ca.reevaluate('ada', '');
    t.equal(ended.endedSessions, false,
            'a group assignment does not match an empty group list');
    ca.reset();
    deny('sig', [{
      type: 'signal.type', op: 'in', values: ['session-revoked']
    }]);
    const signals = CaStore.signals;
    CaStore.signals = function () {
      return null;
    };
    try {
      ended = ca.reevaluate('ada', 'session-revoked');
      t.equal(ended.endedSessions, true,
              'an unreadable signal store ends the sessions');
    } finally {
      CaStore.signals = signals;
    }
    t.equal(ca.reevaluate('', '').endedSessions, false,
            'an empty name ends nothing');
  } finally {
    account.endEverything = real;
  }
  ca.reset();
  log.debug('Leaving reevaluate().');
}

function response(caller) {
  log.debug('Entering response().');
  const res = {
    statusCode: 0, headers: {}, body: null,
    locals: { apiCaller: { name: caller || 'ada' } }
  };
  res.status = function (code) {
    res.statusCode = code;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.set = function (name, value) {
    res.headers[String(name).toLowerCase()] = value;
    return res;
  };
  res.send = function (body) {
    res.body = typeof body === 'string' ? JSON.parse(body) : body;
    return res;
  };
  log.debug('Leaving response().');
  return res;
}

function table() {
  log.debug('Entering table().');
  let get = null;
  let post = null;
  api.ROUTES.forEach(function (row) {
    if (row.path && String(row.path).indexOf('conditional-access') >= 0) {
      get = row;
    }
    if (row.route && String(row.route).indexOf('conditional-access') >= 0) {
      post = row;
    }
  });
  log.debug('Leaving table().');
  return { get: get, post: post };
}

function call(row, action, body, caller) {
  log.debug('Entering call().');
  const res = response(caller);
  row.handler({
    params: { action: action },
    body: JSON.stringify(body || {}),
    headers: { 'content-type': 'application/json' },
    query: {}
  }, res);
  log.debug('Leaving call().');
  return res;
}

function refusalKeys(t, body, what) {
  log.debug('Entering refusalKeys().');
  Object.keys(body || {}).forEach(function (key) {
    t.check(REFUSAL.indexOf(key) >= 0, what + ' may carry ' + key, key);
  });
  noCode(t, body, what + ' has no code');
  log.debug('Leaving refusalKeys().');
}

function handlers(t) {
  log.debug('Entering handlers().');
  ca.reset();
  const rows = table();
  t.check(rows.get && rows.get.operationId === 'getConditionalAccess',
          'GET is registered');
  t.check(rows.post && String(rows.post.route).indexOf(':action') >= 0,
          'POST is one :action route');
  const view = response('ada');
  rows.get.handler({ query: {}, headers: {} }, view);
  t.equal(view.statusCode, HttpStatus.OK, 'the view is 200');
  t.equal(view.headers['cache-control'], 'no-store', 'the view is not stored');
  t.equal(view.body.ok, true, 'the view is ok');
  const saved = call(rows.post, 'save', {
    actor: 'intruder',
    policy: { id: 'api', name: 'api', actions: [{ type: 'deny' }] }
  }, 'ada');
  t.equal(saved.statusCode, HttpStatus.OK, 'save is 200');
  t.equal(saved.headers['cache-control'], 'no-store', 'save is not stored');
  t.equal(saved.body.policy.id, 'api', 'the stored id comes back');
  const audit = require('../common/audit');
  const real = audit.audit;
  const seen = [];
  audit.audit = function (event) {
    seen.push(event);
    return real(event);
  };
  try {
    call(rows.post, 'save', {
      actor: 'intruder',
      policy: { id: 'api', name: 'api', actions: [{ type: 'deny' }] }
    }, 'ada');
  } finally {
    audit.audit = real;
  }
  const admin = seen.filter(function (event) {
    return event.action === 'conditional-access.save';
  })[0];
  t.equal(admin && admin.subject, 'ada',
          'the actor is the token, not a field of the body');
  const unknown = call(rows.post, 'nope', {}, 'ada');
  t.equal(unknown.statusCode, HttpStatus.BAD_REQUEST,
          'an unknown action is 400');
  t.equal(errorCodes.codeOf(unknown), 'STS-CA-0013',
          'an unknown action is STS-CA-0013');
  refusalKeys(t, unknown.body, 'an unknown action');
  t.check(unknown.body.errors[0].indexOf('save') >= 0,
          'the refusal names the actions');
  const missing = call(rows.post, 'remove', { id: 'absent' }, 'ada');
  t.equal(missing.statusCode, HttpStatus.BAD_REQUEST,
          'an unknown id is 400');
  refusalKeys(t, missing.body, 'an unknown id');
  const realSave = CaStore.save;
  CaStore.save = function () {
    throw new Error('disk');
  };
  try {
    const failed = call(rows.post, 'save', {
      policy: { id: 'boom', name: 'boom', actions: [{ type: 'deny' }] }
    }, 'ada');
    t.equal(failed.statusCode, HttpStatus.INTERNAL_SERVER_ERROR,
            'a throw is 500');
    t.equal(errorCodes.codeOf(failed), 'STS-CA-0002',
            'the throw is STS-CA-0002');
    noCode(t, failed.body, 'the 500 sentence has no code');
  } finally {
    CaStore.save = realSave;
  }
  ca.reset();
  log.debug('Leaving handlers().');
}

function gate(t) {
  log.debug('Entering gate().');
  const issuance = require('../common/issuance_gate');
  const previous = issuance.deciderInstalled();
  const previousCa = issuance.caDeciderInstalled();
  const mode = require('../common/mode');
  const open = mode.failsOpenOnPolicyFault;
  try {
    ca.reset();
    on();
    const role = {
      allowed: true, decision: 'Permit',
      why: 'the role policy allowed it'
    };
    issuance.setDecider(function () {
      return role;
    });
    const asked = { kind: 'issue-access-token', application: 'wiki' };
    const miss = issuance.check(asked);
    t.equal(miss, role, 'a miss returns the role object');
    t.equal(miss.allowed, true, 'a miss does not narrow');
    t.equal(miss.conditionalAccess, undefined, 'a miss attaches nothing');
    deny('vacuous', []);
    config.clearOverride('conditionalAccess.enabled');
    const off = issuance.check(asked);
    t.equal(off, role, 'off returns the role object');
    t.equal(off.allowed, true, 'off does not narrow');
    t.equal(off.conditionalAccess, undefined, 'off attaches nothing');
    on();
    asked.preview = true;
    const preview = issuance.check(asked);
    t.equal(preview, role, 'a preview returns the role object');
    t.equal(preview.conditionalAccess, undefined, 'a preview attaches nothing');
    asked.preview = false;
    const denied = issuance.check(asked);
    t.equal(denied, role, 'the denial is the same object');
    t.equal(denied.allowed, false, 'conditional access narrowed the allow');
    t.equal(denied.conditionalAccess.action, 'deny', 'the finding is attached');
    const fresh = {
      allowed: true, decision: 'Permit', why: 'the role policy allowed it'
    };
    issuance.setDecider(function () {
      return fresh;
    });
    issuance.setConditionalAccess(function () {
      throw new Error('ca broke');
    });
    const observed = issuance.check(asked);
    t.equal(observed, fresh, 'development keeps the role object');
    t.equal(observed.allowed, true, 'development does not deny on a throw');
    mode.failsOpenOnPolicyFault = function () {
      return false;
    };
    const closed = issuance.check(asked);
    t.equal(closed.allowed, false, 'product denies when evaluation throws');
    t.equal(errorCodes.codeOf(closed), 'STS-CA-0002',
            'that denial is STS-CA-0002');
  } finally {
    mode.failsOpenOnPolicyFault = open;
    issuance.setDecider(previous);
    issuance.setConditionalAccess(previousCa);
    ca.reset();
  }
  log.debug('Leaving gate().');
}

function isolation(t) {
  log.debug('Entering isolation().');
  on();
  const saved = deny('only-here', []);
  t.check(saved.ok, 'the realm policy saved', errorsOf(saved));
  realms.run('default', function () {
    config.setOverride('conditionalAccess.enabled', true);
    ca.reset();
    const finding = ca.decide(person(), prior());
    t.equal(finding, null, 'another realm does not see this policy');
    config.clearOverride('conditionalAccess.enabled');
  });
  log.debug('Leaving isolation().');
}

function run(t) {
  log.debug('Entering run().');
  clocks(t);
  networks(t);
  const made = realms.create({
    id: REALM, name: REALM, description: 'Created by ' + __filename
  });
  t.check(made.ok, 'a realm to decide in', errorsOf(made));
  if (!made.ok) {
    log.debug('Leaving run(). No realm.');
    return;
  }
  try {
    realms.run(made.realm, function () {
      try {
        featureOff(t);
        sweep(t);
        documents(t);
        modes(t);
        folding(t);
        missing(t);
        windows(t);
        faults(t);
        caps(t);
        simulation(t);
        transfer(t);
        historyOf(t);
        signals(t);
        reevaluate(t);
        handlers(t);
        gate(t);
        isolation(t);
      } finally {
        config.clearOverride('conditionalAccess.enabled');
        ca.reset();
      }
    });
  } finally {
    realms.remove(REALM);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'conditional_access',
  describe: 'conditional access over the XACML PDP (#1396)',
  run: run
};
