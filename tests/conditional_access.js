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
const helpers = require('../common/helpers');
const ldap = require('../ldap/ldap_server');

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

// THE PEOPLE THIS REALM HOLDS: a decision keys a person's signals and
// caps by their directory entry, so the people the cases name exist.
const made = {};

function dnOf(created) {
  log.debug('Entering dnOf().');
  log.debug('Leaving dnOf().');
  return typeof created === 'string' ? created : (created && created.dn);
}

function uuidOf(name) {
  log.debug('Entering uuidOf().');
  const sub = String(helpers.subjectForName(name) || '');
  log.debug('Leaving uuidOf().');
  return sub.indexOf('urn:uuid:') === 0 ? sub.slice(9) : '';
}

function adaUuid() {
  log.debug('Entering adaUuid().');
  log.debug('Leaving adaUuid().');
  return uuidOf('ada');
}

// How many restrictions are in force in the ambient realm: counted by a
// lift that lifts nothing.
function liveRestrictions() {
  log.debug('Entering liveRestrictions().');
  let count = 0;
  CaStore.liftWhere(function () {
    count += 1;
    return false;
  }, Date.now());
  log.debug('Leaving liveRestrictions(). ' + count);
  return count;
}

function people(t) {
  log.debug('Entering people().');
  ['ada', 'bea', 'alice', 'rhea'].forEach(function (name) {
    made[name] = ldap.createUser(name, { invent: false, attributes: {} });
  });
  const group = ldap.createGroup('staff');
  const member = ldap.addGroupMember('staff', 'ada');
  t.check(!!adaUuid() && !!uuidOf('bea') && !!uuidOf('rhea'),
          'the people exist, each with an entryUUID');
  t.check(group && member, 'ada is in staff', JSON.stringify([group, member]));
  log.debug('Leaving people().');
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
    t.equal(ca.decideContext(person(), prior()), null,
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
    const finding = ca.decideContext(person(), prior());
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
  const critical = ca.decideContext(person(), prior());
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
  let finding = ca.decideContext(person(), prior());
  t.equal(finding.allowed, true, 'report-only allows');
  t.equal(finding.enforced, false, 'report-only is not enforced');
  t.equal(finding.reportOnly, true, 'report-only is marked');
  t.equal(finding.action, 'report', 'report-only action is report');
  t.equal(finding.code, 'STS-CA-0006', 'report-only is STS-CA-0006');
  ca.reset();
  saved = deny('audit', [], { mode: 'audit-only' });
  t.check(saved.ok, 'audit-only saved', errorsOf(saved));
  finding = ca.decideContext(person(), prior());
  t.equal(finding.code, 'STS-CA-0016', 'audit-only is STS-CA-0016');
  t.equal(finding.action, 'report', 'audit-only action is report');
  t.equal(finding.auditOnly, true, 'audit-only is marked');
  t.equal(finding.allowed, true, 'audit-only allows');
  ca.reset();
  deny('report', [], { mode: 'report-only' });
  deny('enforce', []);
  finding = ca.decideContext(person(), prior());
  t.equal(finding.action, 'deny', 'an enforcing deny wins over report-only');
  t.equal(finding.code, 'STS-CA-0003', 'the enforcing deny keeps its code');
  t.equal(finding.reportOnly, true, 'the report-only row is still recorded');
  ca.reset();
  ca.save({
    id: 'allow', name: 'allow', effect: 'permit', actions: []
  }, 'ada');
  deny('report', [], { mode: 'report-only' });
  finding = ca.decideContext(person(), prior());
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
  finding = ca.decideContext(person(), prior());
  t.equal(finding.action, 'revoke', 'the lower priority revoke wins');
  ca.reset();
  ca.save({
    id: 'low', name: 'low', priority: 10, actions: [{ type: 'deny' }]
  }, 'ada');
  ca.save({
    id: 'high', name: 'high', priority: 50,
    actions: [{ type: 'revoke-session' }]
  }, 'ada');
  finding = ca.decideContext(person(), prior());
  t.equal(finding.action, 'deny', 'swapped, the lower priority deny wins');
  ca.reset();
  saved = ca.save({
    id: 'step', name: 'step', actions: [{ type: 'step-up', factor: 'mfa' }]
  }, 'ada');
  t.check(saved.ok, 'step-up saved', errorsOf(saved));
  // STEP-UP IS OFFERED ONLY WHERE THE DOOR SAYS IT CAN (caStepUp): a
  // browser issuance at a door with no step-up of its own is refused
  // as unsupported, never told to step up into a dead end.
  const browserOnly = person();
  finding = ca.decideContext(browserOnly, prior());
  t.equal(finding.action, 'unsupported-step-up',
          'a browser issuance at a door with no step-up cannot step up');
  const able = person();
  able.caStepUp = true;
  finding = ca.decideContext(able, prior());
  t.equal(finding.action, 'step-up', 'a door that can step up says so');
  t.equal(finding.code, 'STS-CA-0004', 'step-up is STS-CA-0004');
  t.equal(finding.factor, 'mfa', 'the factor is mfa');
  const quiet = person();
  quiet.caStepUp = true;
  quiet.browser = false;
  finding = ca.decideContext(quiet, prior());
  t.equal(finding.action, 'unsupported-step-up',
          'a non-browser issuance cannot step up');
  t.equal(finding.code, 'STS-CA-0005',
          'that refusal is STS-CA-0005');
  deny('hard', [], { priority: 1 });
  finding = ca.decideContext(person(), prior());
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
  t.equal(ca.decideContext(person(), prior()), null,
          'all is false when one is');
  ca.reset();
  saved = deny('either', [
    { type: 'network.country', op: 'eq', values: ['US'] },
    { type: 'network.country', op: 'eq', values: ['ZZ'] }
  ], { combine: 'any' });
  t.check(saved.ok, 'any saved', errorsOf(saved));
  let finding = ca.decideContext(person(), prior());
  t.equal(finding && finding.code, 'STS-CA-0003', 'any is true when one is');
  ca.reset();
  saved = deny('flipped', [{
    type: 'network.country', op: 'eq', values: ['US'], negate: true
  }]);
  t.check(saved.ok, 'negate saved', errorsOf(saved));
  t.equal(ca.decideContext(person(), prior()), null,
          'negate flips a true country');
  ca.reset();
  deny('other', [{
    type: 'network.country', op: 'eq', values: ['ZZ'], negate: true
  }]);
  finding = ca.decideContext(person(), prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'negate of a false country matches');
  ca.reset();
  deny('wiki-only', [{
    type: 'application.id', op: 'eq', values: ['wiki']
  }]);
  const emptyApp = person();
  emptyApp.application = '';
  t.equal(ca.decideContext(emptyApp, prior()), null,
          'an empty application id is present and misses');
  ca.reset();
  deny('proto', [{
    type: 'protocol', op: 'eq', values: ['OpenID Connect']
  }]);
  const unknown = person();
  unknown.kind = 'not-a-kind';
  unknown.protocol = '';
  finding = ca.decideContext(unknown, prior());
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
  let finding = ca.decideContext(bare, prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'onMissing match is a deny');
  ca.reset();
  deny('closed', [{
    type: 'network.country', op: 'eq', values: ['US'], onMissing: 'unknown'
  }]);
  finding = ca.decideContext(bare, prior());
  t.equal(finding && finding.code, 'STS-CA-0007',
          'onMissing unknown fails closed');
  t.equal(finding.policies[0].pdpAgrees, null,
          'the fail-closed row is not a PDP agreement');
  ca.reset();
  deny('drop', [{
    type: 'network.country', op: 'eq', values: ['US'],
    onMissing: 'not-applicable'
  }]);
  t.equal(ca.decideContext(bare, prior()), null,
          'onMissing not-applicable with nothing else is a miss');
  ca.reset();
  deny('no', [{
    type: 'network.country', op: 'eq', values: ['US'], onMissing: 'no-match'
  }]);
  t.equal(ca.decideContext(bare, prior()), null,
          'onMissing no-match is a miss');
  ca.reset();
  saved = deny('skip', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { onIndeterminate: 'continue' });
  t.check(saved.ok, 'continue saved', errorsOf(saved));
  t.equal(ca.decideContext(bare, prior()), null,
          'continue skips an unknown policy');
  ca.reset();
  deny('pass', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { onIndeterminate: 'permit' });
  finding = ca.decideContext(bare, prior());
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
  let finding = ca.decideContext(person(NIGHT), prior());
  t.equal(finding && finding.code, 'STS-CA-0003', '23:30 New York matches');
  t.equal(ca.decideContext(person(NOON), prior()), null,
          'noon New York does not');
  ca.reset();
  const office = {
    zone: 'America/New_York', start: '09:00', end: '17:00',
    holidays: ['2026-01-14'], onHoliday: 'match', days: []
  };
  saved = deny('holiday', [{ type: 'time.window', window: office }]);
  t.check(saved.ok, 'the holiday window saved', errorsOf(saved));
  finding = ca.decideContext(person(NIGHT), prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'outside hours, a holiday still matches');
  t.equal(ca.decideContext(person(NEXT), prior()), null,
          'the next night is neither the holiday nor the hours');
  ca.reset();
  const skipped = Object.assign({}, office, { onHoliday: 'skip' });
  deny('skip-day', [{ type: 'time.window', window: skipped }]);
  t.equal(ca.decideContext(person(NIGHT), prior()), null,
          'skip does not match the holiday outside hours');
  ca.reset();
  const early = {
    zone: 'America/New_York', start: '09:00', end: '17:00',
    notBefore: '2026-01-20', days: []
  };
  deny('early', [{ type: 'time.window', window: early }]);
  t.equal(ca.decideContext(person(NIGHT), prior()), null,
          'before the window date is a miss, not unknown');
  ca.reset();
  deny('later', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { notBefore: '2026-01-16' });
  t.equal(ca.decideContext(person(), prior()), null,
          'a policy not yet in force is skipped');
  ca.reset();
  deny('ended', [{
    type: 'network.country', op: 'eq', values: ['US']
  }], { notAfter: '2026-01-14' });
  t.equal(ca.decideContext(person(), prior()), null,
          'a policy past its date is skipped');
  ca.reset();
  deny('disabled', [], { enabled: false });
  t.equal(ca.decideContext(person(), prior()), null,
          'a disabled policy is skipped');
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
    const finding = ca.decideContext(person(), prior());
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
    t.equal(ca.decideContext(person(), prior()), null,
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
  const odd = ca.decideContext(person(), prior());
  t.equal(odd && odd.code, 'STS-CA-0011',
          'a non-numeric score is indeterminate, not missing');
  ca.reset();
  deny('sig', [{ type: 'signal.type', op: 'in', values: ['session-revoked'] }]);
  const signals = CaStore.signals;
  CaStore.signals = function () {
    return null;
  };
  try {
    const finding = ca.decideContext(person(), prior());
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
  t.equal(ca.decideContext(quiet, prior()), null,
          'a known-empty signal list does not permit');
  ca.reset();
  log.debug('Leaving faults().');
}

function caps(t) {
  log.debug('Entering caps().');
  ca.reset();
  on();
  const lifetime = 100;
  const scopes = ['read', 'admin'];
  t.equal(ca.capLifetime(lifetime, null), lifetime,
          'no restrictions, the lifetime comes back itself');
  t.equal(ca.constrainScopes(scopes, null), scopes,
          'no restrictions, the scope list comes back itself');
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
  let finding = ca.decideContext(person(), prior());
  t.equal(finding && finding.allowed, true, 'restrictions allow');
  t.equal(finding.restrictions.maxLifetimeSeconds, 30,
          'lifetimes take the minimum');
  t.equal(finding.restrictions.scopes.join(' '), 'read',
          'scopes take the intersection');
  t.equal(ca.capLifetime(100, finding.restrictions), 30,
          'a larger lifetime is capped');
  t.equal(ca.capLifetime(10, finding.restrictions), 10,
          'a smaller lifetime is kept');
  const issued = ca.constrainScopes(['read', 'admin'], finding.restrictions);
  t.equal(issued.join(' '), 'read', 'a list loses a scope the cap drops');
  t.check(issued !== scopes, 'the filtered list is a new array');
  t.equal(ca.constrainScopes('read admin', finding.restrictions), 'read',
          'a scope string is filtered the same way');
  const both = ca.tighter({ maxLifetimeSeconds: 60, scopes: ['a', 'b'] },
                          { maxLifetimeSeconds: 90, scopes: ['b', 'c'] });
  t.check(both.maxLifetimeSeconds === 60 && both.scopes.join() === 'b',
          'two answers\' caps merge to the tighter', JSON.stringify(both));
  // A TOKEN CAP IS NOT STORED: it is the decision's, and the next
  // issuance decides again.
  t.equal(liveRestrictions(), 0, 'a token cap stores no row');
  ca.reset();
  // A session cap, on a policy that matches only a LOW risk.
  const capped = {
    id: 'session', name: 'session', effect: 'deny',
    conditions: [{ type: 'risk.level', op: 'eq', values: ['low'] }],
    actions: [{ type: 'restrict-session', maxAgeSeconds: 50 }]
  };
  saved = ca.save(capped, 'ada');
  t.check(saved.ok, 'the session cap saved', errorsOf(saved));
  finding = ca.decideContext(aged(10), prior());
  t.equal(finding && finding.allowed, true, 'a young session is allowed');
  const key = CaStore.restrictionKey(adaUuid(), 'user', 'app:wiki');
  t.equal((CaStore.restriction(key) || {}).maxAgeSeconds, 50,
          'the cap is stored under the entryUUID, the kind and the ' +
          'application');
  const missed = aged(80);
  missed.risk = { score: 1, level: 'medium' };
  finding = ca.decideContext(missed, prior());
  t.equal(finding && finding.code, 'STS-CA-0015',
          'a later miss still applies the stored cap');
  missed.session = { ageSeconds: 40 };
  t.equal(ca.decideContext(missed, prior()), null,
          'under the stored cap is allowed');
  const elsewhere = aged(80);
  elsewhere.risk = { score: 1, level: 'medium' };
  elsewhere.application = { id: 'mail', classification: 'internal',
                            sensitivity: 'low' };
  t.equal(ca.decideContext(elsewhere, prior()), null,
          'a cap stored for one application does not reach another');
  const unaged = aged(80);
  unaged.risk = { score: 1, level: 'medium' };
  delete unaged.session;
  t.equal(ca.decideContext(unaged, prior()), null,
          'an unknown age does not trip the stored cap');
  missed.session = { ageSeconds: 80 };
  const roleDenied = ca.decideContext(missed, { allowed: false });
  t.check(!roleDenied || roleDenied.code !== 'STS-CA-0015',
          'a role denial is not turned into a stored-cap refusal',
          JSON.stringify(roleDenied && roleDenied.code));
  // Changed (a new revision), the cap the old revision stored is lifted.
  saved = ca.save(Object.assign({}, capped, { name: 'session v2' }), 'ada');
  t.check(saved.ok && CaStore.restriction(key) === null,
          'changing the policy lifts the cap its old revision stored',
          JSON.stringify(CaStore.restriction(key)));
  finding = ca.decideContext(aged(10), prior());
  t.check(CaStore.restriction(key) !== null, 'the new revision stores again');
  ca.remove('session', 'ada');
  t.equal(CaStore.restriction(key), null,
          'removing the policy lifts the cap it stored');
  t.equal(ca.decideContext(missed, prior()), null,
          'a removed policy\'s cap refuses nothing');
  saved = ca.save(capped, 'ada');
  ca.decideContext(aged(10), prior());
  saved = ca.save({
    id: 'tighter', name: 'tighter', effect: 'deny',
    actions: [{ type: 'restrict-session', maxAgeSeconds: 5 }]
  }, 'ada');
  t.check(saved.ok, 'the tighter cap saved', errorsOf(saved));
  finding = ca.decideContext(aged(10), prior());
  t.equal(finding && finding.code, 'STS-CA-0015',
          'a new cap the session already exceeds denies');
  t.equal((CaStore.restriction(key) || {}).maxAgeSeconds, 50,
          'the previous cap is left in place');
  ca.reset();
  log.debug('Leaving caps().');
}

// A CAP FROM BEFORE AN EDIT, ARRIVING LATE (#1396 re-review): another node
// stored a cap under the policy's old revision, and its row reaches this
// node after the edit here lifted the caps — with a later generation, so
// the merge keeps it. It is never applied: a stored cap stands only while
// every policy it names is at the revision that decided it.
function staleCap(t) {
  log.debug('Entering staleCap().');
  ca.reset();
  on();
  const doc = {
    id: 'session', name: 'session', effect: 'deny',
    conditions: [{ type: 'risk.level', op: 'eq', values: ['low'] }],
    actions: [{ type: 'restrict-session', maxAgeSeconds: 50 }]
  };
  ca.save(doc, 'ada');
  const before = CaStore.policy('session').revision;
  ca.save(Object.assign({}, doc, { name: 'session, edited' }), 'ada');
  const after = CaStore.policy('session').revision;
  t.check(before && after && before !== after,
          'an edit gives the policy a new revision', before + ' ' + after);
  const key = CaStore.restrictionKey(adaUuid(), 'user', 'app:wiki');
  const stale = { maxAgeSeconds: 50,
                  policies: [{ id: 'session', revision: before }],
                  gen: 9, at: 1 };
  const merged = CaStore.mergeRestrictions(
    { cleared: true, gen: 2, at: 2 }, stale);
  t.equal(merged.maxAgeSeconds, 50,
          'the late cap wins the merge on its generation');
  CaStore.setRestriction(key, merged, Date.now());
  t.equal((CaStore.restriction(key) || {}).maxAgeSeconds, 50,
          'and is held here');
  const missed = aged(80);
  missed.risk = { score: 1, level: 'medium' };
  const finding = ca.decideContext(missed, prior());
  t.check(!finding || finding.code !== 'STS-CA-0015',
          'a cap stored under the old revision is not applied after the ' +
          'edit', JSON.stringify(finding && finding.code));
  ca.reset();
  log.debug('Leaving staleCap().');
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
  const finding = ca.decideContext(person(), prior());
  t.check(finding && finding.code, 'the deny is recorded',
          finding && finding.code);
  noCode(t, finding.explanation, 'the explanation has no code');
  const rows = ca.history(10).history;
  t.equal(rows.length, 1, 'one decision is remembered');
  t.equal(rows[0].subject, 'ada', 'the row names the subject');
  t.equal(rows[0].decision, 'deny', 'the row names the decision');
  noCode(t, rows[0], 'a history row has no code');
  ca.remove('vacuous', 'ada');
  t.equal(ca.decideContext(person(), prior()), null, 'a miss decides nothing');
  t.equal(ca.history(10).history.length, 1, 'a miss writes no history');
  // ONE ROW PER DECISION, BOUNDED AT THE INSERT.
  deny('vacuous', []);
  const P = require('../conditional-access/properties');
  for (let i = 0; i < P.HISTORY_CAP + 5; i += 1) {
    ca.decideContext(person(), prior());
  }
  t.equal(ca.history(P.HISTORY_CAP * 2).history.length, P.HISTORY_CAP,
          'the history never holds more than its cap');
  const swept = ca.sweep();
  t.equal(swept.history, 0, 'the sweep finds nothing over the cap');
  ca.reset();
  log.debug('Leaving historyOf().');
}

function signals(t) {
  log.debug('Entering signals().');
  ca.reset();
  on();
  t.equal(ca.noteSignal('ada', 'session-revoked'), true,
          'a signal for a person held here is recorded here');
  deny('sig', [{
    type: 'signal.type', op: 'in', values: ['session-revoked']
  }]);
  const asked = person();
  delete asked.signal;
  let finding = ca.decideContext(asked, prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'a stored signal matches without one on the request');
  // THE LIFETIME IS CHECKED AT THE READ: a signal older than the setting
  // is not answered, whatever the sweep did.
  const ttl = config.setOverride('conditionalAccess.signalTtlMinutes', 1);
  t.check(ttl.ok, 'the signal lifetime can be set', errorsOf(ttl));
  const uuid = adaUuid();
  const now = Date.now();
  t.equal(CaStore.signals(uuid, now + 61000, 60000).types.length, 0,
          'a signal past its lifetime is not answered at the read');
  t.equal(CaStore.signals(uuid, now + 1000, 60000).types.length, 1,
          'one inside it is');
  config.clearOverride('conditionalAccess.signalTtlMinutes');
  // THE ADMINISTRATOR'S WAY OUT: clear lifts the person's signals.
  const cleared = ca.act('clear', { username: 'ada' }, 'root');
  t.check(cleared.ok && cleared.signals === true,
          'clear lifts the person\'s signals', JSON.stringify(cleared));
  finding = ca.decideContext(asked, prior());
  t.equal(finding, null, 'a cleared signal no longer matches');
  const nobody = ca.act('clear', { username: 'no-such-person' }, 'root');
  t.equal(errorCodes.codeOf(nobody), 'STS-CA-0017',
          'clearing nobody is STS-CA-0017');
  noCode(t, nobody.errors, 'that refusal has no code in its sentences');
  t.equal(ca.noteSignal('no-such-person', 'session-revoked'), false,
          'a signal for nobody this realm holds is not recorded here');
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
    t.equal(ended.endedSessions, true, 'an explicit deny ends the sessions');
    t.equal(calls[0].name, 'ada', 'the person is the one named');
    t.equal(calls[0].info.by, 'conditional access', 'the end names its cause');
    t.equal(ca.history(10).history.length, 0,
            'a reevaluation writes no history');
    calls.length = 0;
    ca.reset();
    deny('report', [], { mode: 'report-only' });
    ended = ca.reevaluate('ada', '');
    t.equal(ended.endedSessions, false, 'report-only ends nothing');
    t.equal(calls.length, 0, 'report-only does not call the end');
    ca.reset();
    // A NETWORK POLICY IN FORCE: a reevaluation knows no address, so the
    // condition is missing, the issuance answer would be STS-CA-0007,
    // and that is never a reason to end every session.
    deny('outside', [{
      type: 'network.cidr', op: 'in', values: ['lab=10.0.0.0/8'],
      negate: true
    }]);
    ended = ca.reevaluate('ada', '');
    t.equal(ended.endedSessions, false,
            'a policy on a fact the reevaluation does not hold ends nothing');
    t.equal(calls.length, 0, 'the end is not called on a missing fact');
    t.equal(liveRestrictions(), 0, 'and it stores no restriction');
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
      t.equal(ended.endedSessions, false,
              'an unreadable signal store (STS-CA-0014) ends nothing');
      t.equal(ended.undecided, true, 'and leaves it undecided');
    } finally {
      CaStore.signals = signals;
    }
    ca.noteSignal('ada', 'session-revoked');
    ended = ca.reevaluate('ada', '');
    t.equal(ended.endedSessions, true,
            'a stored signal the policy denies on ends the sessions');
    calls.length = 0;
    ca.reset();
    ca.save({
      id: 'staff', name: 'staff', assignments: { groups: ['staff'] },
      actions: [{ type: 'deny' }]
    }, 'ada');
    ended = ca.reevaluate('ada', '');
    t.equal(ended.endedSessions, true,
            'the directory\'s groups decide a group assignment');
    calls.length = 0;
    ended = ca.reevaluate('bea', '');
    t.equal(ended.endedSessions, false,
            'a person outside the group is not ended');
    t.equal(ca.reevaluate('', '').endedSessions, false,
            'an empty name ends nothing');
    // A CALLER THAT HAS TO ASK AGAIN is told from one that need not.
    t.check(!ca.reevaluate('bea', '').undecided &&
            !ca.reevaluate('ada', '').undecided,
            'a person decided about, ended or not, is not undecided');
    account.endEverything = function () {
      return { ended: false };
    };
    t.equal(ca.reevaluate('ada', '').undecided, true,
            'sessions that could not be ended leave it undecided');
    const engine = require('../risk/risk_engine');
    const facts = engine.factsForIssuance;
    engine.factsForIssuance = function () {
      throw new Error('unread');
    };
    try {
      t.equal(ca.reevaluate('bea', '').undecided, true,
              'and so does a standing that cannot be read');
      engine.factsForIssuance = function () {
        return { unread: true };
      };
      t.equal(ca.reevaluate('bea', '').undecided, true,
              'or one the store could not give');
    } finally {
      engine.factsForIssuance = facts;
    }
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
  t.equal(admin && admin.actor, 'ada',
          'the actor is the token, not a field of the body');
  t.equal(admin && admin.category, 'admin',
          'an administrator\'s act is recorded as admin');
  const unknown = call(rows.post, 'nope', {}, 'ada');
  t.equal(unknown.statusCode, HttpStatus.BAD_REQUEST,
          'an unknown action is 400');
  t.equal(errorCodes.codeOf(unknown), 'STS-CA-0013',
          'an unknown action is STS-CA-0013');
  refusalKeys(t, unknown.body, 'an unknown action');
  t.check(unknown.body.errors[0].indexOf('save') >= 0,
          'the refusal names the actions');
  // The shared sentence the protocol job's parity check reads (#3023).
  t.equal(unknown.body.errors[0],
          'Unknown action "nope". The seven are: save, remove, import, ' +
          'export, simulate, history, clear.',
          'the refusal is the shared unknown-action sentence');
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
    t.equal(denied.conditionalAccess.enforced, true,
            'a refusal conditional access made is marked enforced');
    // A PERMIT WITH CAPS IS ATTACHED, NOT ENFORCED, and carries its caps.
    ca.reset();
    ca.save({ id: 'cap', name: 'cap', effect: 'deny',
              actions: [{ type: 'restrict-token', maxLifetimeSeconds: 30,
                          scopes: null }] }, 'ada');
    const capRole = { allowed: true, decision: 'Permit', why: 'roles' };
    issuance.setDecider(function () {
      return capRole;
    });
    const capped = issuance.check({ kind: 'issue-access-token',
                                    application: 'wiki' });
    t.check(capped.allowed === true && capped.conditionalAccess &&
            capped.conditionalAccess.enforced === false &&
            capped.conditionalAccess.restrictions.maxLifetimeSeconds === 30,
            'a permit with caps is attached with enforced false and its ' +
            'caps', JSON.stringify(capped.conditionalAccess &&
                                   [capped.conditionalAccess.enforced,
                                    capped.conditionalAccess.restrictions]));
    // A ROLE REFUSAL is not reported as conditional access's.
    const roleNo = { allowed: false, decision: 'Deny', why: 'no role' };
    issuance.setDecider(function () {
      return roleNo;
    });
    const refused = issuance.check({ kind: 'issue-access-token',
                                     application: 'wiki' });
    t.check(refused.allowed === false && (!refused.conditionalAccess ||
            refused.conditionalAccess.enforced === false),
            'a role refusal with a matching permit is not marked as ' +
            'conditional access\'s', JSON.stringify(refused.conditionalAccess));
    // WHAT THE GATE KNOWS IS HANDED ON: the risk facts it computed.
    const seen = [];
    const installed = issuance.caDeciderInstalled();
    issuance.setConditionalAccess(function (asked, result, known) {
      seen.push(known);
      return installed(asked, result, known);
    });
    issuance.setDecider(function () {
      return { allowed: true, decision: 'Permit', why: 'roles' };
    });
    issuance.check({ kind: 'issue-access-token', application: 'wiki',
                     risk: { level: 'high', score: 90, signals: ['tor'] },
                     device: null });
    t.check(seen.length === 1 && seen[0] && seen[0].risk &&
            seen[0].risk.level === 'high' && seen[0].device === null,
            'the gate hands conditional access the risk and device it ' +
            'decided on', JSON.stringify(seen));
    issuance.setConditionalAccess(installed);
    // OFF COSTS NOTHING: with no role decider the gate gathers the risk
    // facts for conditional access itself, and only when it is on.
    const riskEngine = require('../risk/risk_engine');
    const realFacts = riskEngine.factsForIssuance;
    let gathered = 0;
    riskEngine.factsForIssuance = function () {
      gathered += 1;
      return realFacts.apply(this, arguments);
    };
    try {
      issuance.setDecider(null);
      config.clearOverride('conditionalAccess.enabled');
      issuance.check({ kind: 'issue-access-token', application: 'wiki' });
      t.equal(gathered, 0, 'off, the gate gathers no fact for conditional ' +
              'access');
      on();
      issuance.check({ kind: 'issue-access-token', application: 'wiki' });
      t.check(gathered > 0, 'on, it does', String(gathered));
    } finally {
      riskEngine.factsForIssuance = realFacts;
    }
    ca.reset();
    deny('vacuous', []);
    issuance.setDecider(function () {
      return role;
    });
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
  ca.reset();
  on();
  const saved = deny('only-here', []);
  t.check(saved.ok, 'the realm policy saved', errorsOf(saved));
  const key = CaStore.restrictionKey(adaUuid(), 'user', 'app:wiki');
  CaStore.setRestriction(key, { maxAgeSeconds: 9, policies: [] }, Date.now());
  CaStore.noteSignal(adaUuid(), 'session-revoked', Date.now());
  realms.run('default', function () {
    t.equal(CaStore.restriction(key), null,
            'another realm does not hold this realm\'s restriction');
    t.equal((CaStore.signals(adaUuid(), Date.now(), 60000) || {})
      .types.length, 0, 'nor its signals');
    // Read, never reset: the default realm's own policies are not this
    // test's to drop.
    const there = CaStore.policies().some(function (one) {
      return one.id === 'only-here';
    });
    t.equal(there, false, 'another realm does not hold this policy');
    t.equal(ca.view().policies.some(function (one) {
      return one.id === 'only-here';
    }), false, 'nor does its view list it');
  });
  t.check(CaStore.policies().some(function (one) {
    return one.id === 'only-here';
  }), 'this realm still does');
  ca.reset();
  log.debug('Leaving isolation().');
}

// Two nodes' copies merge to the same answer whichever way round, and
// a lift outranks a stale cap (#1396 review item 9).
function merges(t) {
  log.debug('Entering merges().');
  const a = { types: { x: { at: 10, epoch: 0 }, y: { at: 5, epoch: 0 } },
              epoch: 0, gen: 2 };
  // b saw a clear (epoch 1) and then recorded x and z under it.
  const b = { types: { x: { at: 7, epoch: 1 }, z: { at: 30, epoch: 1 } },
              epoch: 1, gen: 3 };
  const ab = CaStore.mergeSignals(a, b);
  const ba = CaStore.mergeSignals(b, a);
  t.equal(JSON.stringify(ab), JSON.stringify(ba),
          'merging signals converges in either order');
  t.check(ab.types.x.at === 7 && ab.types.z.at === 30 && !('y' in ab.types),
          'a clear wipes what was recorded before it, by generation, and ' +
          'keeps what was recorded under it whatever its instant',
          JSON.stringify(ab));
  t.equal(JSON.stringify(CaStore.mergeSignals(ab, a)), JSON.stringify(ab),
          'merging again changes nothing');
  const legacy = CaStore.mergeSignals({ types: { x: 10, y: 5 },
                                        clearedAt: 6, gen: 1 }, null);
  t.check(Object.keys(legacy.types).join() === 'x' && legacy.epoch === 1,
          'a row written before epochs is read on its own clock once',
          JSON.stringify(legacy));
  const cap = { maxAgeSeconds: 50, policies: [], gen: 4, at: 1 };
  const lift = { cleared: true, gen: 5, at: 2 };
  t.equal(CaStore.mergeRestrictions(cap, lift).cleared, true,
          'a lift at a later generation outranks the stale cap');
  t.equal(CaStore.mergeRestrictions(lift, cap).cleared, true,
          'whichever side holds it');
  const tie = { cleared: true, gen: 4, at: 3 };
  t.equal(CaStore.mergeRestrictions(cap, tie).cleared, true,
          'at the same generation the lift wins');
  t.equal(JSON.stringify(CaStore.mergeRestrictions(
    { maxAgeSeconds: 10, gen: 1 }, { maxAgeSeconds: 20, gen: 1 })),
  JSON.stringify(CaStore.mergeRestrictions(
    { maxAgeSeconds: 20, gen: 1 }, { maxAgeSeconds: 10, gen: 1 })),
  'two caps at one generation converge');
  log.debug('Leaving merges().');
}

// A CLIENT NAMED `Alice` IS NOT THE PERSON `alice` (#1396 review item 4),
// and a person deleted and made again under a name inherits nothing.
function names(t) {
  log.debug('Entering names().');
  ca.reset();
  on();
  deny('sig', [{
    type: 'signal.type', op: 'in', values: ['session-revoked']
  }]);
  ca.noteSignal('alice', 'session-revoked');
  const personAsked = {
    kind: 'issue-access-token', application: 'wiki', now: NIGHT,
    subject: { kind: 'user', name: 'alice' }
  };
  const clientAsked = {
    kind: 'issue-access-token', application: 'wiki', now: NIGHT,
    subject: { kind: 'application', name: 'Alice' }
  };
  let finding = ca.decideContext(personAsked, prior());
  t.equal(finding && finding.code, 'STS-CA-0003',
          'the person alice carries her signal');
  finding = ca.decideContext(clientAsked, prior());
  t.equal(finding, null, 'the client Alice does not carry alice\'s signal');
  ca.reset();
  // A cap for people only, so the client is not held to its own.
  ca.save({
    id: 'cap', name: 'cap', effect: 'deny',
    conditions: [{ type: 'identity.kind', op: 'eq', values: ['user'] }],
    actions: [{ type: 'restrict-session', maxAgeSeconds: 50 }]
  }, 'ada');
  const young = Object.assign({}, personAsked, { kind: 'start-session',
                                                session: { ageSeconds: 5 } });
  ca.decideContext(young, prior());
  t.equal(liveRestrictions(), 1, 'the person\'s session cap is stored');
  const oldClient = Object.assign({}, clientAsked, {
    kind: 'start-session', session: { ageSeconds: 500 } });
  finding = ca.decideContext(oldClient, prior());
  t.check(!finding || finding.code !== 'STS-CA-0015',
          'the client Alice is not held to alice\'s stored cap',
          JSON.stringify(finding && finding.code));
  t.equal(liveRestrictions(), 1,
          'a client\'s decision stores nothing under a person');
  // Deleted and made again: nothing carried over.
  ca.reset();
  ca.noteSignal('rhea', 'session-revoked');
  ca.save({
    id: 'cap', name: 'cap', effect: 'deny',
    actions: [{ type: 'restrict-session', maxAgeSeconds: 50 }]
  }, 'ada');
  ca.decideContext({ kind: 'start-session', application: 'wiki', now: NIGHT,
                     subject: { kind: 'user', name: 'rhea' },
                     session: { ageSeconds: 5 } }, prior());
  const before = uuidOf('rhea');
  const gone = ldap.deletePerson(dnOf(made.rhea), { door: 'the test' });
  t.check(gone && gone.ok, 'rhea is deleted', JSON.stringify(gone));
  made.rhea = ldap.createUser('rhea', { invent: false, attributes: {} });
  const after = uuidOf('rhea');
  t.check(before && after && before !== after,
          'rhea made again is another entry', before + ' ' + after);
  t.equal(CaStore.signals(after, Date.now(), 60000).types.length, 0,
          'the new rhea inherits no signal');
  ca.remove('cap', 'ada');
  deny('sig', [{
    type: 'signal.type', op: 'in', values: ['session-revoked']
  }]);
  finding = ca.decideContext({ kind: 'start-session', application: 'wiki',
                               now: NIGHT,
                               subject: { kind: 'user', name: 'rhea' } },
                             prior());
  t.equal(finding, null, 'the new rhea is not refused on the old signal');
  t.equal(CaStore.restriction(CaStore.restrictionKey(after, 'user',
    'app:wiki')), null, 'the new rhea inherits no stored cap');
  ca.reset();
  log.debug('Leaving names().');
}

function limits(t) {
  log.debug('Entering limits().');
  ca.reset();
  const set = config.setOverride('conditionalAccess.maxPolicies', 2);
  t.check(set.ok, 'the policy limit can be set', errorsOf(set));
  try {
    t.check(deny('one', []).ok && deny('two', []).ok, 'two policies fit');
    const third = deny('three', []);
    t.equal(third.ok, false, 'a third is refused');
    t.equal(errorCodes.codeOf(third), 'STS-CA-0018',
            'the refusal is STS-CA-0018');
    t.equal(deny('two', [], { name: 'two again' }).ok, true,
            'changing a stored policy at the limit is allowed');
    const many = ca.importSet({ policies: [
      { id: 'a', name: 'a', actions: [{ type: 'deny' }] },
      { id: 'b', name: 'b', actions: [{ type: 'deny' }] },
      { id: 'c', name: 'c', actions: [{ type: 'deny' }] }
    ], replace: true }, 'ada');
    t.equal(errorCodes.codeOf(many), 'STS-CA-0018',
            'an import past the limit is refused whole');
    t.equal(CaStore.policies().map(function (one) {
      return one.id;
    }).sort().join(), 'one,two', 'and changes nothing');
  } finally {
    config.clearOverride('conditionalAccess.maxPolicies');
  }
  // AN IMPORT IS ONE UNIT: a write that fails part of the way through
  // puts back what was there.
  const realSave = CaStore.save;
  let count = 0;
  CaStore.save = function (doc) {
    count += 1;
    if (count === 2) {
      throw new Error('disk');
    }
    return realSave(doc);
  };
  let threw = false;
  try {
    ca.importSet({ policies: [
      { id: 'x', name: 'x', actions: [{ type: 'deny' }] },
      { id: 'y', name: 'y', actions: [{ type: 'deny' }] }
    ], replace: true }, 'ada');
  } catch (e) {
    threw = true;
    log.debug('Caught in limits(): ' + ((e && e.message) || e));
  } finally {
    CaStore.save = realSave;
  }
  t.check(threw, 'the failed write is reported');
  t.equal(CaStore.policies().map(function (one) {
    return one.id;
  }).sort().join(), 'one,two',
  'a replace that failed part of the way through left the old set');
  ca.reset();
  log.debug('Leaving limits().');
}

// AN INDETERMINATE SET IS A DENY (#1396 review item 10): the enforcing
// policies as one deny-overrides set answering Indeterminate refuses,
// whatever each policy said on its own.
function setIndeterminate(t) {
  log.debug('Entering setIndeterminate().');
  ca.reset();
  on();
  ca.save({
    id: 'p', name: 'p', effect: 'permit',
    conditions: [{ type: 'risk.level', op: 'eq', values: ['low'] }]
  }, 'ada');
  const pdp = require('../xacml/xacml_pdp');
  const real = pdp.evaluate;
  pdp.evaluate = function (policy, request, options) {
    if (policy && policy.kind === 'PolicySet') {
      return { decision: 'Indeterminate', status: { code: 'x' },
               obligations: [], advice: [] };
    }
    return real(policy, request, options);
  };
  try {
    const finding = ca.decideContext(person(), prior());
    t.check(finding && finding.allowed === false &&
            finding.code === 'STS-CA-0011',
            'a set-level Indeterminate is a deny (STS-CA-0011)',
            JSON.stringify(finding && [finding.allowed, finding.code]));
  } finally {
    pdp.evaluate = real;
  }
  ca.reset();
  log.debug('Leaving setIndeterminate().');
}

// THE SWEEP REACHES EVERY CELL (#1396 re-review). The history, the
// signals and the caps are cell tier: each cell's database holds its own.
// A cluster job is claimed in its own cell's database unless it is one of
// `persistence/tiers.js`'s GLOBAL_JOBS, so the sweep runs once per cell,
// on that cell's leader, over that cell's rows — and must stay off that
// list, which would leave every cell but one unswept.
function sweepJob(t) {
  log.debug('Entering sweepJob().');
  const tiers = require('../persistence/tiers');
  const scheduler = require('../cluster/scheduler');
  const job = scheduler.job(ca.SWEEP_JOB);
  t.check(job && job.scope === 'realm' && job.kind !== 'process',
          'the sweep is a cluster job over every realm',
          JSON.stringify(job && { scope: job.scope, kind: job.kind }));
  t.equal(tiers.isGlobalJob(ca.SWEEP_JOB), false,
          'it is not a global job, so every cell runs it over its own rows');
  t.check(['conditionalAccess.history', 'conditionalAccess.signals',
           'conditionalAccess.restrictions'].every(function (handle) {
    return tiers.mintedTierOf(handle) === 'cell';
  }), 'the stores it sweeps are cell tier');
  log.debug('Leaving sweepJob().');
}

// THE APPLICATION BY EITHER NAME (#3426): `ledger`, whose client_id is
// `ledger-client`; and `desk`, whose client_id `wiki-n` is also the
// identifier of another application. An application's names are its own
// since #3586, so a write can no longer make `desk` (the write is refused,
// STS-AGENT-1030); a realm that held the pair before still does, and `desk`
// is made as it was then, with the registry's lookups of who answers to a
// name stubbed out for that one create (`sharedBefore()`).
const NAMED = [['ledger', 'ledger-client'], ['wiki-n', 'elsewhere'],
               ['desk', 'wiki-n']];

// A create that the check of another application's names does not see: a
// name two applications shared before #3586 (`tests/agent_application_
// names.js`'s `unchecked()`).
function sharedBefore(applications, fn) {
  log.debug('Entering sharedBefore().');
  const real = { name: applications.everyForName,
                 client: applications.everyForClientId };
  applications.everyForName = function () {
    return [];
  };
  applications.everyForClientId = function () {
    return [];
  };
  try {
    return fn();
  } finally {
    applications.everyForName = real.name;
    applications.everyForClientId = real.client;
    log.debug('Leaving sharedBefore().');
  }
}

// What an OAuth 2.0 request naming the application by `name` is decided on,
// as the issuance gate resolves it.
function namedBy(name, extra) {
  log.debug('Entering namedBy().');
  const found = require('../common/applications').clientIdentifierOf(name);
  const out = Object.assign({
    kind: 'issue-access-token', application: name, now: NIGHT,
    applicationEntry: found === name ? '' : found,
    subject: { kind: 'user', name: 'ada' }
  }, extra || {});
  log.debug('Leaving namedBy().');
  return out;
}

// The one policy of a case, on the application's name.
function onName(effect, name, negate, actions) {
  log.debug('Entering onName().');
  ca.reset();
  on();
  const saved = ca.save({
    id: 'named', name: 'named', effect: effect, actions: actions || [],
    conditions: [{ type: 'application.id', op: 'eq', values: [name],
                   negate: negate === true }]
  }, 'ada');
  log.debug('Leaving onName().');
  return saved.ok ? '' : errorsOf(saved);
}

function eitherName(t) {
  log.debug('Entering eitherName().');
  const applications = require('../common/applications');
  const created = NAMED.map(function (one) {
    const make = function () {
      return applications.createApplication({ identifier: one[0],
        protocols: ['oauth2'], fields: { oauthClientId: [one[1]] } });
    };
    const out = one[0] === 'desk' ? sharedBefore(applications, make)
      : make();
    return out.ok ? '' : JSON.stringify(out.errors);
  }).filter(Boolean);
  t.check(!created.length && applications.clientIdentifierOf('wiki-n') ===
          'desk' && applications.clientIdentifierOf('ledger-client') ===
          'ledger', 'the applications, and which one answers for a client_id',
          JSON.stringify(created));
  const DENY = [{ type: 'deny' }];
  const FACTOR = [{ type: 'step-up', factor: 'mfa' }];
  const CAP = [{ type: 'restrict-session', maxAgeSeconds: 50 }];
  const NONE = 'no policy matched';
  // [what, effect, the name in the policy, negated, actions, the name in the
  //  request, the outcome]
  [
    ['a deny naming the identifier holds for its client_id',
     'deny', 'ledger', false, DENY, 'ledger-client', 'STS-CA-0003'],
    ['a deny naming the client_id holds for a request that presents it',
     'deny', 'ledger-client', false, DENY, 'ledger-client', 'STS-CA-0003'],
    ['a permit naming the identifier holds for its client_id',
     'permit', 'ledger', false, [], 'ledger-client', 'permit'],
    ['a deny for every application except the identifier leaves the ' +
     'client_id out', 'deny', 'ledger', true, DENY, 'ledger-client', NONE],
    ['a deny for every application except the client_id leaves it out',
     'deny', 'ledger-client', true, DENY, 'ledger-client', NONE],
    ['and holds for the application by another name', 'deny', 'desk', true,
     DENY, 'ledger-client', 'STS-CA-0003'],
    // A client_id that is another application's identifier.
    ['a permit naming it does not match', 'permit', 'wiki-n', false, [],
     'wiki-n', NONE],
    ['a deny naming it matches', 'deny', 'wiki-n', false, DENY, 'wiki-n',
     'STS-CA-0003'],
    ['a permit for every application except it leaves the client out',
     'permit', 'wiki-n', true, [], 'wiki-n', NONE],
    ['a deny for every application except it does not exempt the client',
     'deny', 'wiki-n', true, DENY, 'wiki-n', 'STS-CA-0003'],
    ['a deny for every application except the client\'s own identifier does',
     'deny', 'desk', true, DENY, 'wiki-n', NONE],
    ['a permit that asks for a second factor and names it matches',
     'permit', 'wiki-n', false, FACTOR, 'wiki-n', 'STS-CA-0005'],
    ['a permit that shortens the session and names it matches',
     'permit', 'wiki-n', false, CAP, 'wiki-n', 'permit'],
    ['a second factor asked of every application except it is asked of ' +
     'the client', 'permit', 'wiki-n', true, FACTOR, 'wiki-n', 'STS-CA-0005']
  ].forEach(function (row) {
    const refused = onName(row[1], row[2], row[3], row[4]);
    const finding = ca.decideContext(namedBy(row[5]), prior());
    const said = !finding ? NONE :
      (finding.allowed ? 'permit' : finding.code);
    // A simulation says the same, from the request's own name.
    const like = ca.simulate({ kind: 'issue-access-token', now: NIGHT,
      application: row[5], subject: { kind: 'user', name: 'ada' } }, 'ada');
    const simulated = !like.ok ? errorsOf(like) :
      (!like.matched.length ? NONE :
        (like.decision === 'permit' ? 'permit' : 'refused'));
    t.check(!refused && said === row[6] && simulated ===
            (/^STS/.test(row[6]) ? 'refused' : row[6]),
            row[0] + ', in a simulation too',
            JSON.stringify([refused, said, simulated]));
  });
  // The gate hands on the entry it resolved, and for a name that is no
  // client_id the entry of that identifier.
  const issuance = require('../common/issuance_gate');
  const previous = issuance.deciderInstalled();
  const previousCa = issuance.caDeciderInstalled();
  try {
    onName('deny', 'desk', false, DENY);
    issuance.setConditionalAccess(ca.decide.bind(ca));
    issuance.setDecider(function () {
      return { allowed: true, decision: 'Permit', why: 'roles' };
    });
    const said = [true, false].map(function (presents) {
      return issuance.check({ kind: 'issue-access-token',
        application: 'wiki-n', presentsClientId: presents, claims: null,
        subject: { kind: 'user', name: 'ada', authenticated: true } })
        .allowed;
    });
    t.equal(said.join(), 'false,true', 'the issuance gate reads the policy ' +
            'by the entry a client_id names, and by no other for a name ' +
            'that is none');
  } finally {
    issuance.setConditionalAccess(previousCa);
    issuance.setDecider(previous);
  }
  ca.reset();
  log.debug('Leaving eitherName().');
}

// The stored session cap of an application a client_id names (#3426).
function capsOfEitherName(t) {
  log.debug('Entering capsOfEitherName().');
  ca.reset();
  on();
  const keyOf = function (name) {
    return CaStore.restrictionKey(adaUuid(), 'user', 'app:' + name);
  };
  const live = function (names) {
    return names.map(function (name) {
      return (CaStore.restriction(keyOf(name)) || {}).maxAgeSeconds || '-';
    }).join();
  };
  const LEDGER = ['ledger', 'ledger-client'];
  const DESK = ['desk', 'wiki-n'];
  // The cap holds on a LOW risk, and a permit without one on a HIGH risk.
  const saved = [ca.save({
    id: 'cap', name: 'cap', effect: 'deny',
    conditions: [{ type: 'risk.level', op: 'eq', values: ['low'] }],
    actions: [{ type: 'restrict-session', maxAgeSeconds: 50 }]
  }, 'ada'), ca.save({
    id: 'open', name: 'open', effect: 'permit',
    conditions: [{ type: 'risk.level', op: 'eq', values: ['high'] }]
  }, 'ada')];
  const asks = function (name, level, seconds) {
    const finding = ca.decideContext(namedBy(name, {
      kind: 'start-session', risk: { score: 1, level: level },
      session: { ageSeconds: seconds } }), prior());
    return finding ? finding.code || 'permit' : 'none';
  };
  const row = function (seconds) {
    return { maxAgeSeconds: seconds,
             policies: [{ id: 'cap',
                          revision: CaStore.policy('cap').revision }] };
  };
  asks('ledger-client', 'low', 10);
  t.check(saved[0].ok && saved[1].ok && live(LEDGER) === '50,-' &&
          liveRestrictions() === 1,
          'a session cap is stored once, under the identifier',
          live(LEDGER));
  t.equal([asks('ledger-client', 'medium', 80), asks('ledger', 'medium', 80)]
    .join(), 'STS-CA-0015,STS-CA-0015', 'and holds under either name');
  // As an older build stored it.
  CaStore.setRestriction(keyOf('ledger-client'), row(20), Date.now());
  t.equal([asks('ledger-client', 'medium', 30),
           asks('ledger-client', 'medium', 10)].join(), 'STS-CA-0015,none',
          'of a cap under the identifier and one an older build stored ' +
          'under the client_id, the shorter holds');
  CaStore.setRestriction(keyOf('ledger-client'), row(90), Date.now());
  t.equal(asks('ledger-client', 'medium', 60), 'STS-CA-0015',
          'whichever of the two it is');
  // A lift that fails half way.
  const lift = CaStore.liftRestriction;
  let calls = 0;
  CaStore.liftRestriction = function () {
    calls += 1;
    if (calls === 2) {
      throw new Error('the store is gone');
    }
    return lift.apply(CaStore, arguments);
  };
  const audited = [];
  const auditModule = require('../common/audit');
  const failure = auditModule.failure;
  auditModule.failure = function (code) {
    audited.push(code);
    return failure.apply(auditModule, arguments);
  };
  const realAudit = auditModule.audit;
  const named = [];
  auditModule.audit = function (one) {
    audited.push(one && one.errorCode);
    if (one && one.action === 'conditional-access.decide') {
      named.push(one.actor);
    }
    return realAudit.apply(auditModule, arguments);
  };
  try {
    asks('ledger-client', 'high', 10);
  } finally {
    CaStore.liftRestriction = lift;
    auditModule.failure = failure;
    auditModule.audit = realAudit;
  }
  t.check(calls === 2 && live(LEDGER) === '50,-' &&
          audited.indexOf('STS-CA-0002') >= 0 &&
          asks('ledger-client', 'medium', 80) === 'STS-CA-0015',
          'a lift that fails between the two leaves the cap that holds, ' +
          'and is recorded', JSON.stringify([calls, live(LEDGER), audited]));
  t.check(named.length > 0 && named.every(function (who) {
    return typeof who === 'string' && who !== '';
  }), 'the audit row of a decision names the person it is about',
          JSON.stringify(named));
  CaStore.setRestriction(keyOf('ledger-client'), row(90), Date.now());
  t.equal([asks('ledger-client', 'high', 10), live(LEDGER),
           asks('ledger-client', 'medium', 80)].join(), 'permit,-,-,none',
          'a permit without a cap lifts both');
  CaStore.setRestriction(keyOf('ledger-client'), row(20), Date.now());
  asks('ledger-client', 'low', 10);
  t.equal(live(LEDGER), '50,-', 'a cap stored now takes the place of the ' +
          'one an older build stored');
  // A client_id that is another application's identifier: that one's cap.
  CaStore.setRestriction(keyOf('wiki-n'), row(20), Date.now());
  t.equal([asks('wiki-n', 'medium', 30), asks('wiki-n', 'high', 10),
           live(DESK)].join(), 'STS-CA-0015,permit,-,20',
          'the cap of an application of that name is read for the client ' +
          'and not lifted by it');
  asks('wiki-n', 'low', 10);
  t.equal(live(DESK), '50,20', 'nor taken away by a cap of the client\'s ' +
          'own');
  const cleared = ca.act('clear', { username: 'ada' }, 'root');
  t.check(cleared.ok && live(LEDGER.concat(DESK)) === '-,-,-,-',
          'an administrator\'s clear lifts every one',
          live(LEDGER.concat(DESK)));
  ca.reset();
  log.debug('Leaving capsOfEitherName().');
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
        people(t);
        featureOff(t);
        sweep(t);
        documents(t);
        modes(t);
        folding(t);
        missing(t);
        windows(t);
        faults(t);
        caps(t);
        staleCap(t);
        simulation(t);
        transfer(t);
        historyOf(t);
        signals(t);
        merges(t);
        names(t);
        eitherName(t);
        capsOfEitherName(t);
        limits(t);
        setIndeterminate(t);
        sweepJob(t);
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
